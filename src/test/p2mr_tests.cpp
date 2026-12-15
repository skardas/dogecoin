// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// PQ prototype: P2MR consensus-path tests (the same VerifyScript call that
// CScriptCheck makes from ConnectBlock), DIP Appendix B vectors and verifier
// timing.

#include "chainparams.h"
#include "policy/policy.h"
#include "coins.h"
#include "validation.h"
#include "consensus/consensus.h"
#include "hash.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqverify.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "test/test_bitcoin.h"
#include "script/shrincs_vectors.h"
#include "script/shrincs.h"
#include "script/pq_kat.h"
#include "key.h"
#include "pubkey.h"
#include "utilstrencodings.h"

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

#include <algorithm>
#include <chrono>
#include <functional>
#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> bytes_t;

namespace {

struct Signer {
    unsigned char suite;
    bytes_t pk;
    virtual bytes_t Sign(const uint256& msg, bool highS = false) const = 0;
    virtual ~Signer() {}
};

//! K: secp256k1 ECDSA, 64-byte compact r||s (libsecp256k1 signs in lower-S form).
struct K1Signer : Signer {
    CKey key;
    K1Signer()
    {
        suite = P2MR_SUITE_SECP256K1;
        key.MakeNewKey(true);
        CPubKey pub = key.GetPubKey();
        pk.assign(pub.begin(), pub.end());
    }
    bytes_t Sign(const uint256& msg, bool highS = false) const
    {
        std::vector<unsigned char> rec;
        BOOST_REQUIRE(key.SignCompact(msg, rec) && rec.size() == 65);
        bytes_t out(rec.begin() + 1, rec.end());
        if (highS) {
            // s' = n - s (big-endian, 32 bytes)
            static const unsigned char N[32] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
                                                0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x3b,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x41};
            int borrow = 0;
            for (int i = 31; i >= 0; i--) {
                int d = (int)N[i] - (int)out[32 + i] - borrow;
                borrow = d < 0;
                out[32 + i] = (unsigned char)(d + (borrow ? 256 : 0));
            }
        }
        return out;
    }
};

#ifdef ENABLE_LIBOQS
struct OQSSigner : Signer {
    OQS_SIG* alg;
    bytes_t sk;
    OQSSigner(unsigned char suiteIn, const char* name)
    {
        suite = suiteIn;
        alg = OQS_SIG_new(name);
        BOOST_REQUIRE(alg != NULL);
        pk.resize(alg->length_public_key);
        sk.resize(alg->length_secret_key);
        BOOST_REQUIRE(OQS_SIG_keypair(alg, pk.data(), sk.data()) == OQS_SUCCESS);
    }
    ~OQSSigner() { OQS_SIG_free(alg); }
    bytes_t Sign(const uint256& msg, bool) const
    {
        bytes_t sig(alg->length_signature);
        size_t len = 0;
        BOOST_REQUIRE(OQS_SIG_sign(alg, sig.data(), &len, msg.begin(), 32, sk.data()) == OQS_SUCCESS);
        sig.resize(len);
        return sig;
    }
};
#endif

bytes_t LeafBody(const std::vector<const Signer*>& signers)
{
    bytes_t body(1, (unsigned char)signers.size());
    for (const Signer* s : signers) {
        body.push_back(s->suite);
        uint256 c = P2MRKeyCommitment(s->suite, s->pk);
        body.insert(body.end(), c.begin(), c.end());
    }
    return body;
}

CScript P2MRScript(const uint256& root)
{
    return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
}

struct Spend {
    CMutableTransaction tx;
    CTxOut spent;
    uint256 root, leaf;
    bytes_t body;
};

Spend MakeSpend(const std::vector<const Signer*>& signers)
{
    Spend sp;
    sp.body = LeafBody(signers);
    sp.leaf = P2MRLeafHash(sp.body);
    sp.root = sp.leaf;
    sp.spent = CTxOut(10 * COIN, P2MRScript(sp.root));
    sp.tx.vin.resize(1);
    sp.tx.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
    sp.tx.vout.push_back(CTxOut(9 * COIN, CScript() << OP_TRUE));
    return sp;
}

bool Verify(const Spend& sp, const std::vector<const Signer*>& signers, unsigned int flags, ScriptError* err,
            int mutate = 0)
{
    CMutableTransaction mtx = sp.tx;
    // compute digest using a temporary tx (witness does not enter the digest)
    CTransaction txNoWit(mtx);
    PrecomputedTransactionData pre(txNoWit);
    pre.InitP2MR(txNoWit, std::vector<CTxOut>(1, sp.spent), Params().GenesisBlock().GetHash());
    CachingTransactionSignatureChecker digestChecker(&txNoWit, 0, sp.spent.nValue, false, pre);
    uint256 D;
    BOOST_REQUIRE(digestChecker.ComputeP2MRSpendDigest(sp.root, sp.leaf, D));
    std::vector<bytes_t>& stack = mtx.vin[0].scriptWitness.stack;
    stack.clear();
    for (const Signer* s : signers) {
        uint256 msg = P2MRSignMessage(s->suite, P2MRKeyCommitment(s->suite, s->pk), D);
        stack.push_back(s->pk);
        stack.push_back(s->Sign(msg, mutate == 1 && s->suite == P2MR_SUITE_SECP256K1));
    }
    stack.push_back(sp.body);
    stack.push_back(bytes_t(1, P2MR_CONTROL_BYTE));
    if (mutate == 2) stack[1][10] ^= 1;
    if (mutate == 3) mtx.vout[0].nValue -= 1; // changes digest after signing
    CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    txdata.InitP2MR(tx, std::vector<CTxOut>(1, sp.spent), Params().GenesisBlock().GetHash());
    CachingTransactionSignatureChecker checker(&tx, 0, sp.spent.nValue, false, txdata);
    return VerifyScript(tx.vin[0].scriptSig, sp.spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, err);
}

const unsigned int BLOCK_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR;

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(legacy_coinbase_signal)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    const auto bytes = ParseHex("6a09446f67654d522f7631");
    const CScript marker(bytes.begin(), bytes.end());
    BOOST_CHECK(marker == LegacyP2MRVoteScript());
    auto prior = marker;
    prior.back() = '0';
    tx.vout.emplace_back(0, prior);
    BOOST_CHECK(!HasLegacyP2MRVote(CTransaction(tx)));
    tx.vout.clear();
    tx.vout.emplace_back(1, marker);
    BOOST_CHECK(!HasLegacyP2MRVote(CTransaction(tx)));
    tx.vout[0].nValue = 0;
    BOOST_CHECK(HasLegacyP2MRVote(CTransaction(tx)));
    tx.vout[0].scriptPubKey << OP_0;
    BOOST_CHECK(!HasLegacyP2MRVote(CTransaction(tx)));
    tx.vout[0].scriptPubKey = CScript() << OP_RETURN << OP_PUSHDATA1;
    tx.vout[0].scriptPubKey.insert(tx.vout[0].scriptPubKey.end(), bytes.begin() + 1, bytes.end());
    BOOST_CHECK(!HasLegacyP2MRVote(CTransaction(tx)));
    tx.vout.emplace_back(0, marker);
    tx.vout.emplace_back(0, marker);
    BOOST_CHECK(HasLegacyP2MRVote(CTransaction(tx)));
    tx.vin[0].prevout.n = 0;
    BOOST_CHECK(!HasLegacyP2MRVote(CTransaction(tx)));
}

BOOST_AUTO_TEST_CASE(legacy_positive_signature_cache)
{
    struct CountingChecker : CachingTransactionSignatureChecker {
        using CachingTransactionSignatureChecker::CachingTransactionSignatureChecker;
        mutable int calls = 0;
        bool VerifyP2MRUncached(unsigned char suite, const bytes_t& pk, const bytes_t& sig, const uint256& msg) const override
        {
            ++calls;
            return CachingTransactionSignatureChecker::VerifyP2MRUncached(suite, pk, sig, msg);
        }
    };
    CTransaction tx;
    PrecomputedTransactionData pre(tx);
    CountingChecker mempool(&tx, 0, 0, true, pre, true);
    CountingChecker block(&tx, 0, 0, false, pre, true);
    CountingChecker witness(&tx, 0, 0, true, pre);
    K1Signer key;
    const uint256 msg = uint256S("42");
    const bytes_t sig = key.Sign(msg);
    BOOST_REQUIRE(mempool.CheckP2MRSignature(key.suite, key.pk, sig, msg));
    BOOST_REQUIRE(mempool.CheckP2MRSignature(key.suite, key.pk, sig, msg));
    BOOST_CHECK_EQUAL(mempool.calls, 1);
    BOOST_REQUIRE(block.CheckP2MRSignature(key.suite, key.pk, sig, msg));
    BOOST_CHECK_EQUAL(block.calls, 0);
    BOOST_REQUIRE(witness.CheckP2MRSignature(key.suite, key.pk, sig, msg));
    BOOST_CHECK_EQUAL(witness.calls, 1);
    bytes_t bad = sig;
    bad.back() ^= 1;
    for (int i = 0; i < 2; ++i)
        BOOST_CHECK(!mempool.CheckP2MRSignature(key.suite, key.pk, bad, msg));
    BOOST_CHECK(!mempool.CheckP2MRSignature(key.suite, key.pk, sig, uint256S("43")));
    BOOST_CHECK(!mempool.CheckP2MRSignature(key.suite, K1Signer().pk, sig, msg));
    BOOST_CHECK(!mempool.CheckP2MRSignature(P2MR_SUITE_SHRINCS, key.pk, sig, msg));
    BOOST_CHECK_EQUAL(mempool.calls, 6);

    const uint256 other = uint256S("44");
    const bytes_t otherSig = key.Sign(other);
    BOOST_REQUIRE(block.CheckP2MRSignature(key.suite, key.pk, otherSig, other));
    BOOST_REQUIRE(mempool.CheckP2MRSignature(key.suite, key.pk, otherSig, other));
    BOOST_CHECK_EQUAL(block.calls, 1);
    BOOST_CHECK_EQUAL(mempool.calls, 7); // A non-storing miss never populates the cache.
}

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(legacy_p521_strict)
{
    const auto pk = ParseHex(KAT_P_PK);
    const auto sig = ParseHex(KAT_P_SIG);
    const unsigned char P = P2MR_SUITE_P521;
    BOOST_REQUIRE(PQVerifySignature(P, pk, sig, uint256()));
    BOOST_CHECK(!PQVerifySignature(P, pk, sig, uint256S("01")));
    BOOST_CHECK(!PQVerifySignature(P, pk, ParseHex(KAT_P_HIGH_S), uint256()));
    for (size_t offset : {0U, 66U}) {
        for (unsigned char value : {0, 255}) {
            auto invalid = sig;
            std::fill_n(invalid.begin() + offset, 66, value);
            BOOST_CHECK(!PQVerifySignature(P, pk, invalid, uint256()));
        }
    }
    for (unsigned char prefix : {0, 4, 6, 7}) {
        auto invalid = pk;
        invalid[0] = prefix;
        BOOST_CHECK(!PQVerifySignature(P, invalid, sig, uint256()));
    }
    // The largest 521-bit integer is the field modulus, not a valid x.
    bytes_t modulus(67, 0xff);
    modulus[0] = 2;
    modulus[1] = 1;
    BOOST_CHECK(!PQVerifySignature(P, modulus, sig, uint256()));
    auto overflow = pk;
    overflow[1] |= 2;
    BOOST_CHECK(!PQVerifySignature(P, overflow, sig, uint256()));
    BOOST_CHECK(!PQVerifySignature(P, pk, bytes_t(sig.begin(), sig.end() - 1), uint256()));
}
#endif

BOOST_AUTO_TEST_CASE(legacy_k_encoding)
{
    auto pk = ParseHex(KAT_K_PK);
    auto sig = ParseHex(KAT_K_SIG);
    const unsigned char k = P2MR_SUITE_SECP256K1;
    BOOST_REQUIRE(PQVerifySignature(k, pk, sig, uint256()));
    BOOST_CHECK(!PQVerifySignature(k, pk, ParseHex(KAT_K_HIGH_S), uint256()));
    BOOST_CHECK(!PQVerifySignature(k, {}, sig, uint256()));
    BOOST_CHECK(!PQVerifySignature(k, pk, {}, uint256()));
    sig.push_back(1);
    BOOST_CHECK(!PQVerifySignature(k, pk, sig, uint256()));
    sig.pop_back();
    pk[0] = 4;
    BOOST_CHECK(!PQVerifySignature(k, pk, sig, uint256()));
}

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(legacy_falcon_encoding)
{
    auto pk = ParseHex(KAT_F_PK);
    auto sig = ParseHex(KAT_F_SIG);
    const unsigned char f = P2MR_SUITE_FALCON;
    BOOST_REQUIRE(PQVerifySignature(f, pk, sig, uint256()));
    for (size_t offset : {0U, 1U, 40U, 41U, 1279U}) {
        auto mutated = sig;
        mutated.at(offset) ^= 1;
        BOOST_CHECK(!PQVerifySignature(f, pk, mutated, uint256()));
    }
    auto bad = pk;
    bad[1] = bad[2] = 0xff; // first 14-bit field element exceeds q
    BOOST_CHECK(!PQVerifySignature(f, bad, sig, uint256()));
    BOOST_CHECK(!PQVerifySignature(f, pk, bytes_t(sig.begin(), sig.end() - 1), uint256()));
    sig.push_back(0);
    BOOST_CHECK(!PQVerifySignature(f, pk, sig, uint256()));
}
#endif

BOOST_AUTO_TEST_CASE(legacy_hash_domains)
{
    // Independent SHA256(taghash || taghash || 32 zero bytes) vectors, displayed as uint256.
    const uint256 zero;
    BOOST_CHECK_EQUAL(LegacyP2MRLeafHash(zero).GetHex(),
                      "22446d36b03119a3154345e7cbc8175bcf92e6960b6ba0572ca13f394ac287bd");
    BOOST_CHECK_EQUAL(LegacyP2MRSpendHash(zero).GetHex(),
                      "efc0f5b827159487720623f2192643afaf54565b629841cdd265b1d821c14a4c");
}

BOOST_AUTO_TEST_CASE(legacy_relay_activation)
{
    CCoinsView base;
    CCoinsViewCache view(&base);
    const uint256 id = uint256S("42");
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(id, 0));
    CScript script;
    script << bytes_t(32, 0) << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) script << OP_2DROP;
    script << OP_DROP << OP_1;
    tx.vout.emplace_back(COIN, script);
    std::string reason;
    BOOST_CHECK(!IsStandardTx(CTransaction(tx), reason, false, true));
    BOOST_CHECK_EQUAL(reason, "legacy-p2mr-zero-root");
    tx.vout[0].scriptPubKey[1] = 1;
    BOOST_CHECK(!IsStandardTx(CTransaction(tx), reason, false, false));
    BOOST_CHECK(IsStandardTx(CTransaction(tx), reason, false, true));
    {
        auto coin = view.ModifyCoins(id);
        coin->nHeight = 89;
        coin->vout = tx.vout;
    }
    for (int i = 0; i < 1650; ++i) tx.vin[0].scriptSig << OP_0;
    BOOST_CHECK(AreInputsStandard(CTransaction(tx), view, 90));
    tx.vin[0].scriptSig << OP_0;
    BOOST_CHECK(!AreInputsStandard(CTransaction(tx), view, 90));
    view.ModifyCoins(id)->nHeight = 90;
    BOOST_CHECK(!AreInputsStandard(CTransaction(tx), view));
    BOOST_CHECK(AreInputsStandard(CTransaction(tx), view, 90));
    view.ModifyCoins(id)->vout[0].scriptPubKey = CScript() << OP_1;
    BOOST_CHECK(!AreInputsStandard(CTransaction(tx), view, 90));
}

BOOST_AUTO_TEST_CASE(legacy_truncated_pushes)
{
    bytes_t data = {0, P2MR_CONTROL_BYTE, 1, P2MR_SUITE_FALCON};
    data.resize(36 + 1793 + 1280, 42);
    CScript script;
    for (size_t i = 0; i < data.size(); i += 520)
        script << bytes_t(data.begin() + i, data.begin() + std::min(i + 520, data.size()));
    for (int i = 6; i < 19; ++i) script << OP_0;
    CScriptWitness stack;
    ScriptError err;
    BOOST_REQUIRE(DecodeLegacyP2MR(script, stack, &err));
    while (!script.empty()) {
        script.pop_back();
        BOOST_REQUIRE(!DecodeLegacyP2MR(script, stack, &err));
    }
}

BOOST_AUTO_TEST_CASE(legacy_v1_envelope)
{
    CScript old;
    old << bytes_t(32, 1) << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) old << OP_2DROP;
    CScript extended(old);
    old << OP_1;
    extended << OP_DROP << OP_1;
    BOOST_CHECK(!old.IsLegacyP2MR());
    BOOST_REQUIRE(extended.IsLegacyP2MR());
    extended[44] = OP_NOP;
    BOOST_CHECK(!extended.IsLegacyP2MR());

    bytes_t p = {0, P2MR_CONTROL_BYTE, 1, P2MR_SUITE_P521};
    p.resize(36 + 67 + 132);
    CScript ss;
    ss << p;
    for (int i = 0; i < 17; ++i) ss << OP_0;
    CScriptWitness stack;
    ScriptError err;
    int64_t cost;
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err)); // missing padding
    ss << OP_0;
    BOOST_REQUIRE(DecodeLegacyP2MR(ss, stack, &err));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err, true));
    BOOST_CHECK_EQUAL(cost, 2650);
    BOOST_CHECK(!GetP2MRInputCost(stack, cost, &err)); // witness v2 unchanged
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SUITE);
    BOOST_CHECK_EQUAL(cost, 0);
    ss << OP_0;
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err));
}

BOOST_AUTO_TEST_CASE(legacy_canonical_envelope)
{
    const unsigned char K = P2MR_SUITE_SECP256K1;
    bytes_t body(34, 0);
    body[0] = 1;
    body[1] = K;
    bytes_t payload = {0, P2MR_CONTROL_BYTE};
    payload.insert(payload.end(), body.begin(), body.end());
    payload.resize(payload.size() + 33 + 64, 42);
    auto pack = [](const bytes_t& value) {
        CScript ss;
        unsigned int n = 0;
        for (size_t i = 0; i < value.size(); i += 520, ++n)
            ss << bytes_t(value.begin() + i, value.begin() + std::min(value.size(), i + 520));
        while (n++ < 19) ss << OP_0;
        return ss;
    };
    CScriptWitness stack;
    ScriptError err;
    int64_t cost;
    CScript ss = pack(payload);
    BOOST_REQUIRE(DecodeLegacyP2MR(ss, stack, &err));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err));
    BOOST_CHECK_EQUAL(cost, 50);
    BOOST_CHECK_EQUAL(ss.size(), 153);
    CScript split;
    split << bytes_t(payload.begin(), payload.begin() + 80) << bytes_t(payload.begin() + 80, payload.end());
    for (int i = 0; i < 17; ++i) split << OP_0;
    BOOST_CHECK(!DecodeLegacyP2MR(split, stack, &err));
    CScript alternate = ss;
    alternate.pop_back();
    alternate << OP_PUSHDATA1 << OP_0;
    BOOST_CHECK(!DecodeLegacyP2MR(alternate, stack, &err));
    ss.back() = OP_1;
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err));
    ss.back() = OP_NOP;
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err));
    for (unsigned char id : {K, P2MR_SUITE_FALCON, P2MR_SUITE_SLHDSA}) {
        bytes_t invalid = {0, P2MR_CONTROL_BYTE, 2, id};
        invalid.resize(36, 0);
        invalid.push_back(K);
        invalid.resize(69 + (id == K ? 97 : 3073) + 97, 0);
        BOOST_CHECK(!DecodeLegacyP2MR(pack(invalid), stack, &err));
    }
    bytes_t max = {8, P2MR_CONTROL_BYTE};
    max.resize(258, 0);
    max.push_back(4);
    for (unsigned char suite : {K, P2MR_SUITE_P521, P2MR_SUITE_FALCON, P2MR_SUITE_SHRINCS}) {
        max.push_back(suite);
        max.resize(max.size() + 32, 0);
    }
    max.resize(max.size() + 97 + 199 + 3073 + 48, 42);
    max.push_back(255);
    max.resize(max.size() + 5776, 42);
    BOOST_REQUIRE_EQUAL(pack(max).size(), 9641);
    BOOST_REQUIRE(DecodeLegacyP2MR(pack(max), stack, &err));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err, true));
    BOOST_CHECK_EQUAL(cost, 3575);
    max.push_back(0);
    BOOST_CHECK(!DecodeLegacyP2MR(pack(max), stack, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCRIPT_SIZE);
}

// DIP §5: a final one-byte chunk must use the minimal opcode for its value.
// PS at depth 0 with a 725-byte stateful S signature gives 1,041 = 2 × 520 + 1
// payload bytes. The decoder checks structure only, so the last byte is free.
BOOST_AUTO_TEST_CASE(legacy_one_byte_chunk)
{
    bytes_t payload = {0, P2MR_CONTROL_BYTE, 2, P2MR_SUITE_P521};
    payload.resize(payload.size() + 32, 0);
    payload.push_back(P2MR_SUITE_SHRINCS);
    payload.resize(payload.size() + 32 + 67 + 132 + 48, 0);
    payload.push_back(255 - 12);
    BOOST_REQUIRE_EQUAL(ShrincsSignatureSize(255 - 12), 725U);
    payload.resize(payload.size() + 724, 7);
    BOOST_REQUIRE_EQUAL(payload.size(), 1041U);
    auto pack = [&](unsigned char last, const CScript& tail) {
        CScript ss;
        ss << bytes_t(payload.begin(), payload.begin() + 520)
           << bytes_t(payload.begin() + 520, payload.begin() + 1040);
        ss += tail;
        for (int i = 3; i < 19; ++i) ss << OP_0;
        return ss;
    };
    CScriptWitness stack;
    ScriptError err;
    struct Case { unsigned char value; CScript minimal, pushed; };
    const std::vector<Case> cases = {
        {5, CScript() << OP_5, CScript() << bytes_t(1, 5)},
        {16, CScript() << OP_16, CScript() << bytes_t(1, 16)},
        {0x81, CScript() << OP_1NEGATE, CScript() << bytes_t(1, 0x81)},
    };
    for (const Case& c : cases) {
        payload.back() = c.value;
        BOOST_CHECK(DecodeLegacyP2MR(pack(c.value, c.minimal), stack, &err));
        BOOST_CHECK_EQUAL(stack.stack[3].back(), c.value); // last byte of the S signature
        BOOST_CHECK(!DecodeLegacyP2MR(pack(c.value, c.pushed), stack, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);
    }
    // 0x00 is data, not padding. It needs 01 00. OP_0 shortens the payload.
    payload.back() = 0;
    BOOST_CHECK(DecodeLegacyP2MR(pack(0, CScript() << bytes_t(1, 0)), stack, &err));
    BOOST_CHECK(!DecodeLegacyP2MR(pack(0, CScript() << OP_0), stack, &err));
    // 17 is above OP_16 and stays a one-byte push.
    payload.back() = 17;
    BOOST_CHECK(DecodeLegacyP2MR(pack(17, CScript() << bytes_t(1, 17)), stack, &err));
}

// DIP §4: a leaf has one to four suites.
BOOST_AUTO_TEST_CASE(legacy_suite_count_bounds)
{
    const unsigned char order[] = {P2MR_SUITE_SECP256K1, P2MR_SUITE_P521, P2MR_SUITE_FALCON, P2MR_SUITE_SHRINCS, 0x56};
    const size_t sizes[] = {33 + 64, 67 + 132, 1793 + 1280, 48 + 5777, 0};
    auto payload = [&](unsigned count, unsigned listed) {
        bytes_t p = {0, P2MR_CONTROL_BYTE, (unsigned char)count};
        for (unsigned i = 0; i < listed; ++i) {
            p.push_back(order[i]);
            p.resize(p.size() + 32, 0);
        }
        for (unsigned i = 0; i < std::min(listed, 4U); ++i) {
            const size_t start = p.size();
            p.resize(start + sizes[i], 9);
            if (order[i] == P2MR_SUITE_SHRINCS) p[start + 48] = 255;
        }
        return p;
    };
    auto pack = [](const bytes_t& value) {
        CScript ss;
        unsigned n = 0;
        for (size_t i = 0; i < value.size(); i += 520, ++n)
            ss << bytes_t(value.begin() + i, value.begin() + std::min(value.size(), i + 520));
        while (n++ < 19) ss << OP_0;
        return ss;
    };
    CScriptWitness stack;
    ScriptError err;
    for (unsigned n = 1; n <= 4; ++n) BOOST_CHECK(DecodeLegacyP2MR(pack(payload(n, n)), stack, &err));
    BOOST_CHECK(!DecodeLegacyP2MR(pack(payload(0, 0)), stack, &err));
    BOOST_CHECK(!DecodeLegacyP2MR(pack(payload(0, 1)), stack, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);
    BOOST_CHECK(!DecodeLegacyP2MR(pack(payload(5, 5)), stack, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);
    // The retired 0x51 suite is unknown.
    bytes_t retired = payload(1, 1);
    retired[3] = 0x51;
    BOOST_CHECK(!DecodeLegacyP2MR(pack(retired), stack, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SUITE);
}

// DIP §6: every listed field enters D, and scriptSig bytes do not.
BOOST_AUTO_TEST_CASE(legacy_spend_digest_fields)
{
    CScript p2mr;
    p2mr << bytes_t(32, 3) << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) p2mr << OP_2DROP;
    p2mr << OP_DROP << OP_1;
    BOOST_REQUIRE(p2mr.IsLegacyP2MR());
    struct Input { CMutableTransaction tx; std::vector<CTxOut> spent; uint256 genesis, root, leaf; unsigned int index; };
    Input base;
    base.tx.nVersion = 1;
    base.tx.nLockTime = 7;
    base.tx.vin.emplace_back(COutPoint(uint256S("11"), 0), CScript(), 0xfffffffe);
    base.tx.vin.emplace_back(COutPoint(uint256S("22"), 3), CScript(), 0xffffffff);
    base.tx.vout.emplace_back(5 * COIN, CScript() << OP_TRUE);
    base.tx.vout.emplace_back(2 * COIN, CScript() << OP_2);
    base.spent = {CTxOut(10 * COIN, p2mr), CTxOut(3 * COIN, CScript() << OP_DUP)};
    base.genesis = Params().GenesisBlock().GetHash();
    base.root = uint256S("33");
    base.leaf = uint256S("44");
    base.index = 0;
    auto digest = [](const Input& in) {
        const CTransaction tx(in.tx);
        PrecomputedTransactionData data(tx);
        data.InitP2MR(tx, in.spent, in.genesis);
        TransactionSignatureChecker checker(&tx, in.index, in.spent[in.index].nValue, data);
        uint256 d;
        BOOST_REQUIRE(checker.ComputeP2MRSpendDigest(in.root, in.leaf, d));
        return d;
    };
    const uint256 reference = digest(base);
    std::vector<std::pair<std::string, std::function<void(Input&)>>> changes = {
        {"genesis", [](Input& i) { i.genesis = uint256S("01"); }},
        {"version", [](Input& i) { i.tx.nVersion = 2; }},
        {"input count", [](Input& i) { i.tx.vin.pop_back(); i.spent.pop_back(); }},
        {"own prevout hash", [](Input& i) { i.tx.vin[0].prevout.hash = uint256S("12"); }},
        {"own prevout index", [](Input& i) { i.tx.vin[0].prevout.n = 1; }},
        {"own spent value", [](Input& i) { i.spent[0].nValue -= 1; }},
        {"own sequence", [](Input& i) { i.tx.vin[0].nSequence = 0; }},
        {"other prevout hash", [](Input& i) { i.tx.vin[1].prevout.hash = uint256S("23"); }},
        {"other prevout index", [](Input& i) { i.tx.vin[1].prevout.n = 4; }},
        {"other spent value", [](Input& i) { i.spent[1].nValue += 1; }},
        {"other spent script", [](Input& i) { i.spent[1].scriptPubKey = CScript() << OP_DROP; }},
        {"other sequence", [](Input& i) { i.tx.vin[1].nSequence = 1; }},
        {"output count", [](Input& i) { i.tx.vout.pop_back(); }},
        {"output value", [](Input& i) { i.tx.vout[1].nValue += 1; }},
        {"output script", [](Input& i) { i.tx.vout[1].scriptPubKey = CScript() << OP_3; }},
        {"locktime", [](Input& i) { i.tx.nLockTime = 8; }},
        {"input index", [](Input& i) { i.index = 1; }},
        {"root", [](Input& i) { i.root = uint256S("34"); }},
        {"leaf", [](Input& i) { i.leaf = uint256S("45"); }},
        {"input order", [](Input& i) { std::swap(i.tx.vin[0], i.tx.vin[1]); std::swap(i.spent[0], i.spent[1]); i.index = 1; }},
    };
    for (const auto& change : changes) {
        Input changed = base;
        change.second(changed);
        BOOST_CHECK_MESSAGE(digest(changed) != reference, change.first);
    }
    Input sigs = base;
    sigs.tx.vin[0].scriptSig = CScript() << OP_0 << bytes_t(80, 1);
    sigs.tx.vin[1].scriptSig = CScript() << OP_1;
    BOOST_CHECK(digest(sigs) == reference);
    // The legacy tag wraps D, so a witness-profile digest never verifies here.
    BOOST_CHECK(LegacyP2MRSpendHash(reference) != reference);
}

// DIP §10: the published single-leaf root and script.
BOOST_AUTO_TEST_CASE(legacy_dip_section10_vector)
{
    const bytes_t pk = ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const uint256 commit = P2MRKeyCommitment(P2MR_SUITE_SECP256K1, pk);
    bytes_t body = {1, P2MR_SUITE_SECP256K1};
    body.insert(body.end(), commit.begin(), commit.end());
    const uint256 root = LegacyP2MRLeafHash(P2MRLeafHash(body));
    BOOST_CHECK_EQUAL(HexStr(root.begin(), root.end()),
                      "4e7efc1b28fbce76a55a83eaeb0ba04af6699c5081dfe0118600a319f6ed7331");
    CScript script;
    script << bytes_t(root.begin(), root.end()) << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) script << OP_2DROP;
    script << OP_DROP << OP_1;
    BOOST_CHECK(script.IsLegacyP2MR());
    BOOST_CHECK_EQUAL(HexStr(script.begin(), script.end()),
                      "204e7efc1b28fbce76a55a83eaeb0ba04af6699c5081dfe0118600a319f6ed7331b9756d6d6d6d6d6d6d6d6d7551");
}

// DIP §2.1: windows count only their own blocks, a candidate never counts
// itself, lock-in survives expiry and later votes change nothing.
BOOST_AUTO_TEST_CASE(legacy_vote_windows)
{
    Consensus::Params params = Params().GetConsensus(0);
    params.LegacyP2MRStart = 40;
    params.LegacyP2MRExpiry = 80;
    std::vector<CBlockIndex> chain(130);
    for (size_t h = 0; h < chain.size(); ++h) {
        chain[h].nHeight = h;
        chain[h].pprev = h ? &chain[h - 1] : nullptr;
        chain[h].BuildSkip();
    }
    auto vote = [&](int from, int to, bool on) {
        for (int h = from; h < to; ++h) {
            if (on) chain[h].nStatus |= BLOCK_LEGACY_PQ_VOTE;
            else chain[h].nStatus &= ~BLOCK_LEGACY_PQ_VOTE;
        }
    };
    auto state = [&](int candidate) { return GetLegacyP2MRState(&chain[candidate - 1], params); };

    // Votes before S count nowhere.
    vote(0, 40, true);
    BOOST_CHECK_EQUAL(state(40).status, "started");
    BOOST_CHECK_EQUAL(state(40).votes, 0);
    BOOST_CHECK_EQUAL(state(39).status, "defined");
    // 14 votes plus the 15th at height 59: candidate 59 does not count itself.
    vote(40, 54, true);
    vote(59, 60, true);
    BOOST_CHECK_EQUAL(state(59).status, "started");
    BOOST_CHECK_EQUAL(state(59).votes, 14);
    BOOST_CHECK_EQUAL(state(60).status, "locked_in");
    BOOST_CHECK_EQUAL(state(60).height, 70);
    BOOST_CHECK_EQUAL(state(69).status, "locked_in");
    BOOST_CHECK(!IsLegacyP2MREnabled(&chain[68], params));
    BOOST_CHECK_EQUAL(state(70).status, "active");
    BOOST_CHECK(IsLegacyP2MREnabled(&chain[69], params));
    // Votes after lock-in, and silence after expiry, leave H unchanged.
    vote(60, 130, true);
    BOOST_CHECK_EQUAL(state(85).height, 70);
    vote(60, 130, false);
    BOOST_CHECK_EQUAL(state(85).status, "active");
    BOOST_CHECK_EQUAL(state(120).height, 70);

    // Without the 15th vote the first window fails. 15 votes spread across
    // two windows never combine, and votes at or after E count nowhere.
    vote(59, 60, false);
    vote(60, 61, true);
    BOOST_CHECK_EQUAL(state(60).status, "started");
    BOOST_CHECK_EQUAL(state(60).votes, 0);
    BOOST_CHECK_EQUAL(state(61).votes, 1);
    vote(80, 130, true);
    BOOST_CHECK_EQUAL(state(80).status, "failed");
    BOOST_CHECK_EQUAL(state(120).status, "failed");
    BOOST_CHECK_EQUAL(state(120).height, std::numeric_limits<int>::max());
    BOOST_CHECK(!IsLegacyP2MREnabled(&chain[119], params));
    // Exactly 15 in the second window locks in at 80, active from 90 even after expiry.
    vote(60, 75, true);
    BOOST_CHECK_EQUAL(state(79).status, "started");
    BOOST_CHECK_EQUAL(state(80).status, "locked_in");
    BOOST_CHECK_EQUAL(state(80).height, 90);
    BOOST_CHECK_EQUAL(state(90).status, "active");
}

// DIP Appendix B.3: the C++ helpers must reproduce the published vectors.
BOOST_AUTO_TEST_CASE(p2mr_cost_bounds)
{
    for (int64_t limit : {MAX_P2MR_INPUT_COST, MAX_P2MR_TX_COST, MAX_P2MR_BLOCK_COST}) {
        int64_t total = limit - 50;
        BOOST_CHECK(AddP2MRCost(total, 50, limit));
        BOOST_CHECK(!AddP2MRCost(total, 1, limit));
        BOOST_CHECK(!AddP2MRCost(total, -1, limit));
        BOOST_CHECK(!AddP2MRCost(total, INT64_MAX, limit));
        BOOST_CHECK_EQUAL(total, limit);
    }
    CScriptWitness wit;
    bytes_t body(100);
    body[0] = 3;
    body[1] = P2MR_SUITE_FALCON;
    body[34] = P2MR_SUITE_SHRINCS;
    body[67] = P2MR_SUITE_SLHDSA;
    wit.stack = {bytes_t(1793), bytes_t(1280), bytes_t(48), bytes_t(5777, 255),
                 bytes_t(32), bytes_t(7856), body, bytes_t(1, P2MR_CONTROL_BYTE)};
    int64_t cost;
    ScriptError err;
    BOOST_REQUIRE(GetP2MRInputCost(wit, cost, &err));
    BOOST_CHECK_EQUAL(cost, MAX_P2MR_INPUT_COST);
    for (unsigned int i = 0; i < 255; ++i) {
        wit.stack[3] = bytes_t(ShrincsSignatureSize(i), i);
        BOOST_REQUIRE(GetP2MRInputCost(wit, cost, &err));
        BOOST_CHECK_EQUAL(cost, 875);
    }
    wit.stack[5].pop_back();
    BOOST_CHECK(!GetP2MRInputCost(wit, cost, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SUITE);
    // Bad last length wins over an earlier commitment mismatch.
    CScript empty;
    BOOST_CHECK(!VerifyScript(empty, P2MRScript(uint256S("01")), &wit, BLOCK_FLAGS, BaseSignatureChecker(), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SUITE);
}

BOOST_AUTO_TEST_CASE(p2mr_backend_profile)
{
#ifdef ENABLE_LIBOQS
    BOOST_CHECK(CheckP2MRBackends());
    BOOST_CHECK(CheckP2MRBackends(true));
#else
    BOOST_CHECK(!CheckP2MRBackends());
#endif
}

BOOST_AUTO_TEST_CASE(p2mr_appendix_b_vectors)
{
    bytes_t pkK(33, 'k'), pkS(48, 's');
    bytes_t entryK(1, 0x50), entryS(1, 0x54);
    uint256 cK = P2MRKeyCommitment(0x50, pkK), cS = P2MRKeyCommitment(0x54, pkS);
    entryK.insert(entryK.end(), cK.begin(), cK.end());
    entryS.insert(entryS.end(), cS.begin(), cS.end());
    bytes_t body(1, 2); body.insert(body.end(), entryK.begin(), entryK.end()); body.insert(body.end(), entryS.begin(), entryS.end());
    bytes_t bodyK(1, 1); bodyK.insert(bodyK.end(), entryK.begin(), entryK.end());
    bytes_t bodyS(1, 1); bodyS.insert(bodyS.end(), entryS.begin(), entryS.end());
    uint256 KS = P2MRLeafHash(body), LK = P2MRLeafHash(bodyK), LS = P2MRLeafHash(bodyS);
    uint256 OR = P2MRBranchHash(LK, LS);
    BOOST_CHECK(OR == P2MRBranchHash(LS, LK));
    BOOST_CHECK_EQUAL(HexStr(body), "02501e21c668b50b59b80df68cdde5649c2663bc3a4b3d5725d9dbadc7105393f1a254fc8c943dfe2b8a95b3fd17307e4bcf50c101cf8c1508427d733bb2d5b296706a");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(KS)), "5220d1ee780e270b9cffbbfa1a96456fdfcdae7717c8914597cd7ddd85a2b2153ec7");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(OR)), "522080dcf8c4cb20d7df09d163b9aa3be94c673066baa5378b54753c0fa5fc83c34e");
    BOOST_CHECK_EQUAL("d1" + HexStr(LS), "d1ac7f9e17b381bebc2a54d1d9aa54d7aa697ac2c46cdfe75a0476fb3225471a82");
    BOOST_CHECK_EQUAL("d1" + HexStr(LK), "d1e71310073da8278cc93ed4e1e7575aef76b6298342de50426b7d5e72eaa36623");
}

// Same call CScriptCheck makes from ConnectBlock with block flags.
BOOST_AUTO_TEST_CASE(p2mr_consensus_path)
{
    K1Signer p;
    std::vector<const Signer*> sP{&p};
    Spend sp = MakeSpend(sP);
    ScriptError err;
    BOOST_CHECK(Verify(sp, sP, BLOCK_FLAGS, &err));
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 1)); // high-s (n - s) rejected, not normalized
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 2)); // corrupted r
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 3)); // output changed after signing
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);

    // Suite K encoding edge cases, directly against the verifier.
    {
        uint256 m = uint256S("0xabcdef");
        bytes_t good = p.Sign(m);
        BOOST_CHECK(PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, good, m));
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, p.Sign(m, true), m));   // high-S
        bytes_t rOverflow = good; std::fill(rOverflow.begin(), rOverflow.begin() + 32, 0xff);
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, rOverflow, m));         // r >= n
        bytes_t sZero = good; std::fill(sZero.begin() + 32, sZero.end(), 0x00);
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, sZero, m));             // s == 0
        CPubKey full = p.key.GetPubKey(); full.Decompress();
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, bytes_t(full.begin(), full.end()), good, m)); // uncompressed
        bytes_t der; BOOST_REQUIRE(p.key.Sign(m, der));
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, der, m));               // DER not accepted
    }

    // Before stage 2 (no P2MR flag) a v2 program is unknown-version: any witness passes,
    // which is why wallets must not fund P2MR before activation.
    CMutableTransaction junk = sp.tx;
    junk.vin[0].scriptWitness.stack = {bytes_t(1, 0)};
    CTransaction jtx(junk);
    PrecomputedTransactionData jd(jtx);
    CachingTransactionSignatureChecker jc(&jtx, 0, sp.spent.nValue, false, jd);
    BOOST_CHECK(VerifyScript(jtx.vin[0].scriptSig, sp.spent.scriptPubKey, &jtx.vin[0].scriptWitness,
                             SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, jc, &err));
    BOOST_CHECK(!VerifyScript(jtx.vin[0].scriptSig, sp.spent.scriptPubKey, &jtx.vin[0].scriptWitness,
                              BLOCK_FLAGS, jc, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);

    // The same wrapped v2 program keeps stage-1 semantics on earlier coins.
    const CScript& redeem = sp.spent.scriptPubKey;
    const uint160 id = Hash160(redeem.begin(), redeem.end());
    const CScript wrapped = CScript() << OP_HASH160 << bytes_t(id.begin(), id.end()) << OP_EQUAL;
    const CScript push = CScript() << bytes_t(redeem.begin(), redeem.end());
    Spend wrappedSpend = sp;
    wrappedSpend.spent.scriptPubKey = wrapped;
    wrappedSpend.tx.vin[0].scriptSig = push;
    BOOST_CHECK(Verify(wrappedSpend, sP, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, &err));
    BOOST_CHECK(!Verify(wrappedSpend, sP, BLOCK_FLAGS, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);

    // All-zero root is falsy under legacy Script: never spendable on any node.
    CTxOut zero(10 * COIN, P2MRScript(uint256()));
    BOOST_CHECK(!VerifyScript(jtx.vin[0].scriptSig, zero.scriptPubKey, &jtx.vin[0].scriptWitness, BLOCK_FLAGS, jc, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(shrincs_domains)
{
    const auto pk = ParseHex(SHRINCS_PK);
    const uint256 zero;
    const auto pop = ShrincsPurpose::MigrationPoP;
    const auto spend = ParseHex(SHRINCS_SIGS[5]);
    const auto possession = ParseHex(SHRINCS_POP);
    BOOST_CHECK(VerifyShrincs(pk, possession, zero, pop));
    BOOST_CHECK(!VerifyShrincs(pk, possession, zero));
    BOOST_CHECK(!VerifyShrincs(pk, spend, zero, pop));
    BOOST_CHECK(!VerifyShrincs(pk, ParseHex(SHRINCS_POP_STATEFUL), zero, pop));
    BOOST_CHECK(!VerifyShrincs(pk, ParseHex(SHRINCS_EMPTY), zero));
    BOOST_CHECK(!VerifyShrincs(pk, ParseHex(SHRINCS_EMPTY), zero, pop));

    uint256 migration;
    static const unsigned char fixture[] = "test-only M";
    CSHA256().Write(fixture, sizeof(fixture)-1).Finalize(migration.begin());
    const auto proof = ParseHex(SHRINCS_DESTINATION);
    BOOST_CHECK(VerifyShrincsPoP(pk, proof, migration));
    BOOST_CHECK(!VerifyShrincs(pk, proof, uint256(ParseHex(SHRINCS_DEST_MSG))));
    migration.begin()[0] ^= 1;
    BOOST_CHECK(!VerifyShrincsPoP(pk, proof, migration));
}

BOOST_AUTO_TEST_CASE(p2mr_leaf_versions)
{
    for (bool reserved : {false, true}) {
        const uint256 root(ParseHex(reserved ? SHRINCS_D2_ROOT : SHRINCS_D0_ROOT));
        const CTxOut spent(10 * COIN, P2MRScript(root));
        CMutableTransaction m;
        m.nVersion = 1;
        m.vin.emplace_back(COutPoint(uint256S("01"), 0));
        m.vout.emplace_back(9 * COIN, CScript() << OP_TRUE);
        CTransaction tx(m);
        PrecomputedTransactionData data(tx);
        data.InitP2MR(tx, {spent}, uint256());
        CachingTransactionSignatureChecker checker(&tx, 0, spent.nValue, false, data);
        CScriptWitness wit;
        wit.stack = {ParseHex(SHRINCS_PK), ParseHex(reserved ? SHRINCS_D2_SIG : SHRINCS_D0_SIG)};
        if (reserved) wit.stack.emplace_back();
        wit.stack.push_back(ParseHex(reserved ? SHRINCS_D2_BODY : SHRINCS_D0_BODY));
        wit.stack.push_back(bytes_t(1, reserved ? 0xd3 : 0xd1));
        ScriptError err;
        auto check = [&](unsigned flags) {
            return VerifyScript(CScript(), spent.scriptPubKey, &wit, flags, checker, &err);
        };
        int64_t cost;
        BOOST_REQUIRE(GetP2MRInputCost(wit, cost, &err));
        BOOST_CHECK_EQUAL(cost, 200);
        BOOST_REQUIRE(check(BLOCK_FLAGS));
        BOOST_CHECK_EQUAL(check(BLOCK_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM), !reserved);
        if (reserved) {
            wit.stack[2].resize(8192);
            BOOST_CHECK(check(BLOCK_FLAGS));
            wit.stack[2].push_back(0);
            BOOST_CHECK(!check(BLOCK_FLAGS));
            wit.stack[2].clear();
            wit.stack[3].back() ^= 1;
            BOOST_CHECK(!check(BLOCK_FLAGS));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_ROOT);
            wit.stack[3].back() ^= 1;
        }
        wit.stack[1].back() ^= 1;
        BOOST_CHECK(!check(BLOCK_FLAGS));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
        wit.stack[1].back() ^= 1;
        wit.stack[wit.stack.size()-2][1] = 0xff;
        BOOST_CHECK(!check(BLOCK_FLAGS));
        wit.stack[wit.stack.size()-2][1] = P2MR_SUITE_SHRINCS;
        for (unsigned i = 0; i < 256; ++i) {
            if (i == (reserved ? 0xd3u : 0xd1u)) continue;
            wit.stack.back()[0] = i;
            BOOST_REQUIRE(!check(BLOCK_FLAGS));
        }
    }
}

BOOST_AUTO_TEST_CASE(shrincs_reference_vectors)
{
    const bytes_t pk = ParseHex(SHRINCS_PK);
    const uint256 msg;
    BOOST_REQUIRE(PQSuiteAvailable(P2MR_SUITE_SHRINCS));
    BOOST_CHECK(!VerifyShrincs(pk, bytes_t(), msg));
    for (const char* hex : SHRINCS_SIGS) {
        bytes_t sig = ParseHex(hex);
        BOOST_REQUIRE_EQUAL(sig.size(), ShrincsSignatureSize(sig.front()));
        BOOST_CHECK(PQVerifySignature(P2MR_SUITE_SHRINCS, pk, sig, msg));
        BOOST_CHECK(!VerifyShrincs(pk, sig, uint256S("01")));
        for (unsigned off : {0u, 16u, 32u}) {
            bytes_t other = pk;
            other[off] ^= 1;
            BOOST_CHECK(!VerifyShrincs(other, sig, msg));
        }
        bytes_t altered = sig;
        altered.back() ^= 1;
        BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        altered = sig;
        altered.front() ^= 1;
        BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        if (sig[0] == 254) {
            altered = sig;
            altered[17] = 2;
            BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        }
        sig.push_back(0);
        BOOST_CHECK(!VerifyShrincs(pk, sig, msg));
        sig.resize(sig.size() - 2);
        BOOST_CHECK(!VerifyShrincs(pk, sig, msg));
    }
}

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(p2mr_falcon_padding_and_timing)
{
    K1Signer p;
    OQSSigner f(P2MR_SUITE_FALCON, OQS_SIG_alg_falcon_padded_1024);
    OQSSigner h(P2MR_SUITE_SLHDSA, OQS_SIG_alg_sphincs_sha2_128s_simple);

    // Falcon-padded: the last byte is zero padding in practice; altering it must fail.
    uint256 msg = uint256S("0x1234");
    bytes_t sig = f.Sign(msg, false);
    BOOST_CHECK(PQVerifySignature(P2MR_SUITE_FALCON, f.pk, sig, msg));
    bytes_t bad = sig; bad.back() ^= 0x01;
    BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_FALCON, f.pk, bad, msg));
    BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SHRINCS, bytes_t(48, 1), bytes_t(5777, 0), msg));

    // Verification time per suite (median of N), printed for the DIP size/cost table.
    const Signer* all[] = {&p, &f, &h};
    for (const Signer* s : all) {
        bytes_t sg = s->Sign(msg, false);
        std::vector<double> us;
        for (int i = 0; i < 101; i++) {
            auto t0 = std::chrono::steady_clock::now();
            bool ok = PQVerifySignature(s->suite, s->pk, sg, msg);
            auto t1 = std::chrono::steady_clock::now();
            BOOST_REQUIRE(ok);
            us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
        std::sort(us.begin(), us.end());
        printf("P2MR_VERIFY_US suite=0x%02x median=%.1f p99=%.1f pk=%u sig=%u\n", s->suite, us[50], us[99],
               (unsigned)s->pk.size(), (unsigned)sg.size());
    }

    // Baseline: secp256k1 ECDSA (libsecp256k1), as used by legacy P2PKH.
    {
        CKey k; k.MakeNewKey(true);
        std::vector<unsigned char> sg;
        BOOST_REQUIRE(k.Sign(msg, sg));
        CPubKey pub = k.GetPubKey();
        std::vector<double> us;
        for (int i = 0; i < 101; i++) {
            auto t0 = std::chrono::steady_clock::now();
            bool ok = pub.Verify(msg, sg);
            auto t1 = std::chrono::steady_clock::now();
            BOOST_REQUIRE(ok);
            us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
        std::sort(us.begin(), us.end());
        printf("P2MR_VERIFY_US suite=secp256k1 median=%.1f p99=%.1f pk=33 sig=%u\n", us[50], us[99], (unsigned)sg.size());
    }

    // End-to-end PFH through VerifyScript.
    std::vector<const Signer*> sPFH{&p, &f, &h};
    Spend sp = MakeSpend(sPFH);
    ScriptError err;
    BOOST_CHECK(Verify(sp, sPFH, BLOCK_FLAGS, &err));
}
#endif

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(p2mr_profile_benchmark)
{
    struct Sample { unsigned char suite; bytes_t pk, sig; };
    const Sample k{P2MR_SUITE_SECP256K1, ParseHex(KAT_K_PK), ParseHex(KAT_K_SIG)};
    const Sample f{P2MR_SUITE_FALCON, ParseHex(KAT_F_PK), ParseHex(KAT_F_SIG)};
    const Sample h{P2MR_SUITE_SLHDSA, ParseHex(KAT_H_PK), ParseHex(KAT_H_SIG)};
    auto run = [](const char* policy, int depth, std::vector<Sample> samples) {
        for (int mode = 0; mode < 3; ++mode) {
            if (mode == 2) samples.back().sig.back() ^= 1; // include late path failures
            std::vector<double> us;
            const uint256 good, bad = uint256S("01");
            for (int i = 0; i < 101; ++i) {
                auto start = std::chrono::steady_clock::now();
                bool ok = true;
                for (const Sample& s : samples)
                    ok &= PQVerifySignature(s.suite, s.pk, s.sig, mode == 1 && &s == &samples.back() ? bad : good);
                auto end = std::chrono::steady_clock::now();
                BOOST_REQUIRE(ok == (mode == 0));
                us.push_back(std::chrono::duration<double, std::micro>(end-start).count());
            }
            std::sort(us.begin(), us.end());
            printf("PQBENCH %s %d %s %.1f %.1f %.1f\n", policy, depth, mode == 0 ? "ok" : (mode == 1 ? "bad-message" : "bad-signature"), us[50], us[95], us[99]);
        }
    };
    run("K", 0, {k});
    const Sample p{P2MR_SUITE_P521, ParseHex(KAT_P_PK), ParseHex(KAT_P_SIG)};
    run("P", 0, {p});
    run("F", 0, {f});
    run("H", 0, {h});
    for (const char* hex : SHRINCS_SIGS) {
        const Sample s{P2MR_SUITE_SHRINCS, ParseHex(SHRINCS_PK), ParseHex(hex)};
        const int depth = 255 - s.sig.front();
        run("S", depth, {s});
        if (depth == 1 || depth == 0 || depth == 255) {
            run("KS", depth, {k,s});
            run("PS", depth, {p,s});
            run("KFS", depth, {k,f,s});
            run("KPFS", depth, {k,p,f,s});
        }
    }
}
#endif

BOOST_AUTO_TEST_SUITE_END()
