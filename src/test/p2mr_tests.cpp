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
    const auto bytes = ParseHex("6a09446f676550512f7632");
    const CScript marker(bytes.begin(), bytes.end());
    BOOST_CHECK(marker == LegacyP2MRVoteScript());
    auto prior = marker;
    prior.back() = '1';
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
    BOOST_CHECK_EQUAL(LegacyP2MRLeafHash(zero, false).GetHex(),
                      "583c40fab8980088a31473b34460f1f397e8c8f03255d9b315577f8316fc2146");
    BOOST_CHECK_EQUAL(LegacyP2MRLeafHash(zero, true).GetHex(),
                      "22446d36b03119a3154345e7cbc8175bcf92e6960b6ba0572ca13f394ac287bd");
    BOOST_CHECK_EQUAL(LegacyP2MRSpendHash(zero, false).GetHex(),
                      "875ace40809ec01a7b03d109b0c9631bd8e20f4969a348c4e0afbb2ce8b268ad");
    BOOST_CHECK_EQUAL(LegacyP2MRSpendHash(zero, true).GetHex(),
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
    script << OP_1;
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
    for (bool extended : {false, true}) {
        CScript script;
        for (size_t i = 0; i < data.size(); i += 520)
            script << bytes_t(data.begin() + i, data.begin() + std::min(i + 520, data.size()));
        for (int i = 6; i < (extended ? 19 : 18); ++i) script << OP_0;
        CScriptWitness stack;
        ScriptError err;
        BOOST_REQUIRE(DecodeLegacyP2MR(script, stack, &err, extended));
        while (!script.empty()) {
            script.pop_back();
            BOOST_REQUIRE(!DecodeLegacyP2MR(script, stack, &err, extended));
        }
    }
}

BOOST_AUTO_TEST_CASE(legacy_extended_envelope)
{
    CScript old;
    old << bytes_t(32, 1) << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) old << OP_2DROP;
    CScript extended(old);
    old << OP_1;
    extended << OP_DROP << OP_1;
    BOOST_REQUIRE(old.IsLegacyP2MR());
    BOOST_CHECK(!old.IsExtendedLegacyP2MR());
    BOOST_REQUIRE(extended.IsExtendedLegacyP2MR());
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
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err)); // v1 never accepts P
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err, true)); // missing padding
    ss << OP_0;
    BOOST_REQUIRE(DecodeLegacyP2MR(ss, stack, &err, true));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err, true));
    BOOST_CHECK_EQUAL(cost, 500);
    BOOST_CHECK(!GetP2MRInputCost(stack, cost, &err)); // witness v2 unchanged
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SUITE);
    BOOST_CHECK_EQUAL(cost, 0);
    ss << OP_0;
    BOOST_CHECK(!DecodeLegacyP2MR(ss, stack, &err, true));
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
        while (n++ < 18) ss << OP_0;
        return ss;
    };
    CScriptWitness stack;
    ScriptError err;
    int64_t cost;
    CScript ss = pack(payload);
    BOOST_REQUIRE(DecodeLegacyP2MR(ss, stack, &err));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err));
    BOOST_CHECK_EQUAL(cost, 50);
    BOOST_CHECK_EQUAL(ss.size(), 152);
    CScript split;
    split << bytes_t(payload.begin(), payload.begin() + 80) << bytes_t(payload.begin() + 80, payload.end());
    for (int i = 0; i < 16; ++i) split << OP_0;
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
    max.push_back(3);
    for (unsigned char suite : {K, P2MR_SUITE_FALCON, P2MR_SUITE_SHRINCS}) {
        max.push_back(suite);
        max.resize(max.size() + 32, 0);
    }
    max.resize(max.size() + 97 + 3073 + 48, 42);
    max.push_back(255);
    max.resize(max.size() + 5776, 42);
    BOOST_REQUIRE_EQUAL(pack(max).size(), 9407);
    BOOST_REQUIRE(DecodeLegacyP2MR(pack(max), stack, &err));
    BOOST_REQUIRE(GetP2MRInputCost(stack, cost, &err));
    BOOST_CHECK_EQUAL(cost, 925);
    max.push_back(0);
    BOOST_CHECK(!DecodeLegacyP2MR(pack(max), stack, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCRIPT_SIZE);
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
