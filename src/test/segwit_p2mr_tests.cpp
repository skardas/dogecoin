// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bech32.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/merkle.h"
#include "crypto/common.h"
#include "crypto/sha256.h"
#include "key.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/segwit_p2mr.h"
#include "script/shrincs.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "serialize.h"
#include "streams.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "version.h"

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <vector>

#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> bytes_t;

namespace {

const char* SEGWIT_CTX = "dogecoin/segwit-p2mr/v1";

bytes_t TaggedHashBytes(const std::string& tag, const bytes_t& data)
{
    uint256 h = SegWitP2MRTaggedHash(tag, data);
    return bytes_t(h.begin(), h.end());
}

struct TestSigner {
    unsigned char suite;
    bytes_t pk;
    virtual bytes_t Sign(const uint256& msg) const = 0;
    virtual ~TestSigner() {}
};

struct SchnorrSigner : TestSigner {
    secp256k1_context* ctx;
    secp256k1_keypair kp;
    SchnorrSigner(const bytes_t& sk32)
    {
        suite = SEGWIT_P2MR_SUITE_MUSIG;
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        BOOST_REQUIRE(ctx != nullptr);
        BOOST_REQUIRE(sk32.size() == 32);
        BOOST_REQUIRE(secp256k1_keypair_create(ctx, &kp, sk32.data()) == 1);
        secp256k1_xonly_pubkey xonly;
        BOOST_REQUIRE(secp256k1_keypair_xonly_pub(ctx, &xonly, nullptr, &kp) == 1);
        pk.resize(32);
        BOOST_REQUIRE(secp256k1_xonly_pubkey_serialize(ctx, pk.data(), &xonly) == 1);
    }
    ~SchnorrSigner() { secp256k1_context_destroy(ctx); }
    bytes_t Sign(const uint256& msg) const
    {
        bytes_t sig(64);
        unsigned char aux[32] = {};
        BOOST_REQUIRE(secp256k1_schnorrsig_sign32(ctx, sig.data(), msg.begin(), &kp, aux) == 1);
        return sig;
    }
};

// BIP 327 MuSig2 2-of-2 KeyAgg + signing helper (produces on-chain BIP 340 x-only pk & sig).
struct MuSig2PairSigner : TestSigner {
    secp256k1_context* ctx;
    secp256k1_keypair aggKp;
    bytes_t pkSorted0, pkSorted1;

    MuSig2PairSigner(const bytes_t& skA, const bytes_t& skB)
    {
        suite = SEGWIT_P2MR_SUITE_MUSIG;
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        BOOST_REQUIRE(ctx != nullptr);

        auto pub33 = [&](const bytes_t& sk) {
            secp256k1_pubkey p;
            BOOST_REQUIRE(secp256k1_ec_pubkey_create(ctx, &p, sk.data()) == 1);
            bytes_t out(33);
            size_t len = 33;
            BOOST_REQUIRE(secp256k1_ec_pubkey_serialize(ctx, out.data(), &len, &p, SECP256K1_EC_COMPRESSED) == 1);
            return std::make_pair(out, p);
        };
        auto a = pub33(skA);
        auto b = pub33(skB);
        bytes_t s0 = skA, s1 = skB;
        if (a.first > b.first) {
            std::swap(a, b);
            std::swap(s0, s1);
        }
        pkSorted0 = a.first;
        pkSorted1 = b.first;

        bytes_t listInput;
        listInput.insert(listInput.end(), pkSorted0.begin(), pkSorted0.end());
        listInput.insert(listInput.end(), pkSorted1.begin(), pkSorted1.end());
        bytes_t L = TaggedHashBytes("KeyAgg list", listInput);

        // Compute coefficient a0 for pkSorted0; pkSorted1 is second distinct key -> a1 = 1
        bytes_t c0Input = L;
        c0Input.insert(c0Input.end(), pkSorted0.begin(), pkSorted0.end());
        bytes_t a0 = TaggedHashBytes("KeyAgg coefficient", c0Input);
        bool distinct = (pkSorted0 != pkSorted1);
        bytes_t a1(32, 0);
        if (distinct) {
            a1[31] = 1;
        } else {
            a1 = a0;
        }

        // Verify Q via pubkey_tweak_mul + combine
        secp256k1_pubkey q0 = a.second, q1 = b.second;
        BOOST_REQUIRE(secp256k1_ec_pubkey_tweak_mul(ctx, &q0, a0.data()) == 1);
        BOOST_REQUIRE(secp256k1_ec_pubkey_tweak_mul(ctx, &q1, a1.data()) == 1);
        const secp256k1_pubkey* pts[2] = {&q0, &q1};
        secp256k1_pubkey Q;
        BOOST_REQUIRE(secp256k1_ec_pubkey_combine(ctx, &Q, pts, 2) == 1);

        secp256k1_xonly_pubkey xonly;
        int parity = 0;
        BOOST_REQUIRE(secp256k1_xonly_pubkey_from_pubkey(ctx, &xonly, &parity, &Q) == 1);
        pk.resize(32);
        BOOST_REQUIRE(secp256k1_xonly_pubkey_serialize(ctx, pk.data(), &xonly) == 1);

        // Aggregate secret key d = a0*s0 + a1*s1
        bytes_t term0 = s0, term1 = s1;
        BOOST_REQUIRE(secp256k1_ec_seckey_tweak_mul(ctx, term0.data(), a0.data()) == 1);
        BOOST_REQUIRE(secp256k1_ec_seckey_tweak_mul(ctx, term1.data(), a1.data()) == 1);
        bytes_t d = term0;
        BOOST_REQUIRE(secp256k1_ec_seckey_tweak_add(ctx, d.data(), term1.data()) == 1);
        BOOST_REQUIRE(secp256k1_keypair_create(ctx, &aggKp, d.data()) == 1);
        secp256k1_xonly_pubkey checkX;
        BOOST_REQUIRE(secp256k1_keypair_xonly_pub(ctx, &checkX, nullptr, &aggKp) == 1);
        bytes_t checkPk(32);
        BOOST_REQUIRE(secp256k1_xonly_pubkey_serialize(ctx, checkPk.data(), &checkX) == 1);
        BOOST_REQUIRE(checkPk == pk);
    }
    ~MuSig2PairSigner() { secp256k1_context_destroy(ctx); }
    bytes_t Sign(const uint256& msg) const
    {
        bytes_t sig(64);
        unsigned char aux[32] = {};
        BOOST_REQUIRE(secp256k1_schnorrsig_sign32(ctx, sig.data(), msg.begin(), &aggKp, aux) == 1);
        return sig;
    }
};

#ifdef ENABLE_LIBOQS
struct OQSCtxSigner : TestSigner {
    OQS_SIG* alg;
    bytes_t sk;
    OQSCtxSigner(unsigned char suiteIn, const char* algName)
    {
        suite = suiteIn;
        alg = OQS_SIG_new(algName);
        BOOST_REQUIRE(alg != nullptr);
        BOOST_REQUIRE(alg->sig_with_ctx_support);
        pk.resize(alg->length_public_key);
        sk.resize(alg->length_secret_key);
        BOOST_REQUIRE(OQS_SIG_keypair(alg, pk.data(), sk.data()) == OQS_SUCCESS);
    }
    ~OQSCtxSigner() { OQS_SIG_free(alg); }
    bytes_t Sign(const uint256& msg) const
    {
        bytes_t sig(alg->length_signature);
        size_t len = 0;
        BOOST_REQUIRE(OQS_SIG_sign_with_ctx_str(
            alg, sig.data(), &len, msg.begin(), 32,
            reinterpret_cast<const uint8_t*>(SEGWIT_CTX), std::strlen(SEGWIT_CTX),
            sk.data()) == OQS_SUCCESS);
        sig.resize(len);
        return sig;
    }
};
#endif

// Deterministic stateful SHRINCS test signer (depth 8, indicator 247, context "dogecoin/segwit-p2mr/v1").
struct ShrincsStatefulTestSigner : TestSigner {
    std::array<unsigned char, 16> pkSeed;
    std::array<unsigned char, 16> skSeed;
    std::array<unsigned char, 16> slRoot;
    std::array<unsigned char, 16> sfRoot;
    std::vector<std::array<unsigned char, 16>> leaves;
    mutable uint64_t nextIndex = 0;

    static std::array<unsigned char, 16> Trunc16(CSHA256 h)
    {
        unsigned char full[32];
        h.Finalize(full);
        std::array<unsigned char, 16> out;
        std::copy_n(full, 16, out.begin());
        return out;
    }

    CSHA256 Prefix() const
    {
        unsigned char zeros[48] = {};
        CSHA256 h;
        h.Write(pkSeed.data(), 16).Write(zeros, 48);
        return h;
    }

    CSHA256 Addr(unsigned char layer, uint64_t idx, unsigned char type, uint32_t a = 0, uint32_t b = 0, uint32_t c = 0) const
    {
        unsigned char adrs[22];
        adrs[0] = layer;
        WriteBE64(adrs + 1, idx);
        adrs[9] = type;
        WriteBE32(adrs + 10, a);
        WriteBE32(adrs + 14, b);
        WriteBE32(adrs + 18, c);
        CSHA256 h = Prefix();
        h.Write(adrs, type == 22 ? 10 : 22);
        return h;
    }

    std::array<unsigned char, 16> SkLeafChain(uint64_t idx, uint32_t i) const
    {
        unsigned char adrs[22];
        adrs[0] = 247;
        WriteBE64(adrs + 1, idx);
        adrs[9] = 16; // C_CHAIN
        WriteBE32(adrs + 10, 0);
        WriteBE32(adrs + 14, i);
        WriteBE32(adrs + 18, 0);
        CSHA256 h = Prefix();
        h.Write(adrs, 22).Write(skSeed.data(), 16);
        return Trunc16(h);
    }

    ShrincsStatefulTestSigner(unsigned char seedTag)
    {
        suite = SEGWIT_P2MR_SUITE_SHRINCS;
        for (size_t i = 0; i < 16; ++i) {
            pkSeed[i] = static_cast<unsigned char>(seedTag + i);
            skSeed[i] = static_cast<unsigned char>(seedTag ^ 0xa5 ^ i);
            slRoot[i] = static_cast<unsigned char>(seedTag ^ 0x5a ^ i);
        }
        leaves.resize(256);
        for (uint64_t idx = 0; idx < 256; ++idx) {
            CSHA256 pkHash = Addr(247, idx, 17, 0); // C_PK
            for (uint32_t i = 0; i < 32; ++i) {
                auto x = SkLeafChain(idx, i);
                for (uint32_t j = 0; j < 15; ++j) {
                    x = Trunc16(Addr(247, idx, 16, 0, i, j).Write(x.data(), 16));
                }
                pkHash.Write(x.data(), 16);
            }
            leaves[idx] = Trunc16(pkHash);
        }
        std::vector<std::array<unsigned char, 16>> cur = leaves;
        for (unsigned char layer = 247; layer < 255; ++layer) {
            std::vector<std::array<unsigned char, 16>> nxt(cur.size() / 2);
            for (size_t i = 0; i < nxt.size(); ++i) {
                nxt[i] = Trunc16(Addr(static_cast<unsigned char>(layer + 1), i, 18) // FXMSS
                                     .Write(cur[2 * i].data(), 16)
                                     .Write(cur[2 * i + 1].data(), 16));
            }
            cur.swap(nxt);
        }
        sfRoot = cur[0];
        pk.clear();
        pk.insert(pk.end(), pkSeed.begin(), pkSeed.end());
        pk.insert(pk.end(), slRoot.begin(), slRoot.end());
        pk.insert(pk.end(), sfRoot.begin(), sfRoot.end());
    }

    bytes_t Sign(const uint256& msg) const
    {
        uint64_t idx = nextIndex++;
        BOOST_REQUIRE(idx < 256);
        std::array<unsigned char, 16> R;
        {
            CSHA256 hr;
            hr.Write(skSeed.data(), 16).Write(msg.begin(), 32);
            R = Trunc16(hr);
        }
        unsigned char leaf[9];
        leaf[0] = 247;
        WriteBE64(leaf + 1, idx);
        const unsigned char prefix[2] = {0, static_cast<unsigned char>(std::strlen(SEGWIT_CTX))};
        unsigned char innerD[32], d[32];
        CSHA256 outer;
        outer.Write(R.data(), 16).Write(pkSeed.data(), 16);
        CSHA256 inner = outer;
        inner.Write(sfRoot.data(), 16)
             .Write(leaf, 9)
             .Write(prefix, 2)
             .Write(reinterpret_cast<const unsigned char*>(SEGWIT_CTX), prefix[1])
             .Write(slRoot.data(), 16)
             .Write(msg.begin(), 32)
             .Finalize(innerD);
        outer.Write(innerD, 32).Write(leaf, 9).Finalize(d);

        unsigned char zeros8[8] = {};
        uint16_t cnt = 0;
        std::array<unsigned char, 16> mapped;
        while (true) {
            unsigned char cntBE[2] = {static_cast<unsigned char>(cnt >> 8), static_cast<unsigned char>(cnt & 0xff)};
            mapped = Trunc16(Addr(247, idx, 22).Write(d, 32).Write(zeros8, 8).Write(cntBE, 2));
            unsigned sum = 0;
            for (int i = 0; i < 16; ++i) sum += (mapped[i] >> 4) + (mapped[i] & 0x0f);
            if (sum == 240) break;
            ++cnt;
            BOOST_REQUIRE(cnt < 65535);
        }

        bytes_t sig;
        sig.reserve(660);
        sig.push_back(247);
        sig.insert(sig.end(), R.begin(), R.end());
        sig.push_back(static_cast<unsigned char>(idx));
        sig.push_back(static_cast<unsigned char>(cnt >> 8));
        sig.push_back(static_cast<unsigned char>(cnt & 0xff));
        for (uint32_t i = 0; i < 32; ++i) {
            unsigned digit = (mapped[i / 2] >> (i % 2 ? 0 : 4)) & 15;
            auto x = SkLeafChain(idx, i);
            for (uint32_t j = 0; j < digit; ++j) {
                x = Trunc16(Addr(247, idx, 16, 0, i, j).Write(x.data(), 16));
            }
            sig.insert(sig.end(), x.begin(), x.end());
        }
        std::vector<std::array<unsigned char, 16>> cur = leaves;
        uint64_t walk = idx;
        for (unsigned char layer = 247; layer < 255; ++layer) {
            const auto& sib = cur[walk ^ 1];
            sig.insert(sig.end(), sib.begin(), sib.end());
            std::vector<std::array<unsigned char, 16>> nxt(cur.size() / 2);
            for (size_t i = 0; i < nxt.size(); ++i) {
                nxt[i] = Trunc16(Addr(static_cast<unsigned char>(layer + 1), i, 18)
                                     .Write(cur[2 * i].data(), 16)
                                     .Write(cur[2 * i + 1].data(), 16));
            }
            cur.swap(nxt);
            walk >>= 1;
        }
        BOOST_REQUIRE(sig.size() == 660);
        return sig;
    }
};

struct ClauseSpec {
    unsigned char suite;
    unsigned char k;
    std::vector<const TestSigner*> signers;
    std::vector<unsigned char> chooseIndices; // length k, strictly ascending
};

struct BuiltLeaf {
    bytes_t body;
    uint256 leafHash;
    std::vector<ClauseSpec> clauses;
    std::vector<std::vector<uint256>> sortedCommitments;
    std::vector<std::vector<unsigned char>> sortedOrigToNewIdx;
};

BuiltLeaf BuildLeaf(unsigned char flags, uint32_t cltv, uint32_t csv,
                    const std::vector<ClauseSpec>& clauses,
                    unsigned char leafVersion = SEGWIT_P2MR_LEAF_VERSION)
{
    BuiltLeaf bl;
    bl.clauses = clauses;
    bl.body.push_back(flags);
    if (flags & SEGWIT_P2MR_FLAG_CLTV) {
        for (int b = 0; b < 4; ++b) bl.body.push_back(static_cast<unsigned char>((cltv >> (8 * b)) & 0xff));
    }
    if (flags & SEGWIT_P2MR_FLAG_CSV) {
        for (int b = 0; b < 4; ++b) bl.body.push_back(static_cast<unsigned char>((csv >> (8 * b)) & 0xff));
    }
    bl.body.push_back(static_cast<unsigned char>(clauses.size()));

    for (const auto& cl : clauses) {
        bl.body.push_back(cl.suite);
        bl.body.push_back(cl.k);
        bl.body.push_back(static_cast<unsigned char>(cl.signers.size()));

        std::vector<std::pair<uint256, unsigned char>> pairs;
        for (size_t j = 0; j < cl.signers.size(); ++j) {
            uint256 c = SegWitP2MRKeyCommitment(cl.suite, cl.signers[j]->pk);
            pairs.emplace_back(c, static_cast<unsigned char>(j));
        }
        std::sort(pairs.begin(), pairs.end(), [](const std::pair<uint256, unsigned char>& a, const std::pair<uint256, unsigned char>& b) {
            return std::memcmp(a.first.begin(), b.first.begin(), 32) < 0;
        });
        std::vector<uint256> commits;
        std::vector<unsigned char> origToNew(cl.signers.size());
        for (size_t idx = 0; idx < pairs.size(); ++idx) {
            commits.push_back(pairs[idx].first);
            origToNew[pairs[idx].second] = static_cast<unsigned char>(idx);
            bl.body.insert(bl.body.end(), pairs[idx].first.begin(), pairs[idx].first.end());
        }
        bl.sortedCommitments.push_back(std::move(commits));
        bl.sortedOrigToNewIdx.push_back(std::move(origToNew));
    }

    bl.leafHash = SegWitP2MRLeafHash(leafVersion, bl.body);
    return bl;
}

CScript WitnessV2ScriptPubKey(const uint256& root)
{
    bytes_t raw(root.begin(), root.end());
    return CScript() << OP_2 << raw;
}

void SignSegWitP2MRInput(CMutableTransaction& mtx, unsigned int nIn,
                         const std::vector<CTxOut>& spentOutputs,
                         const uint256& genesisHash,
                         const BuiltLeaf& leaf,
                         const std::vector<uint256>& siblings,
                         const uint256& root,
                         unsigned char hashType = 0x00,
                         const bytes_t* annex = nullptr)
{
    uint256 spendDigest;
    BOOST_REQUIRE(ComputeSegWitP2MRSpendDigest(
        CTransaction(mtx), nIn, spentOutputs, genesisHash, hashType,
        annex, leaf.leafHash, root, spendDigest));

    CScriptWitness wit;
    if (hashType == 0x00) {
        wit.stack.push_back(bytes_t{});
    } else {
        wit.stack.push_back(bytes_t{hashType});
    }

    for (size_t ci = 0; ci < leaf.clauses.size(); ++ci) {
        const ClauseSpec& cl = leaf.clauses[ci];
        std::vector<std::pair<unsigned char, size_t>> chosen;
        for (unsigned char origIdx : cl.chooseIndices) {
            chosen.emplace_back(leaf.sortedOrigToNewIdx[ci][origIdx], origIdx);
        }
        std::sort(chosen.begin(), chosen.end());
        for (const auto& pair : chosen) {
            const unsigned char sortedIdx = pair.first;
            const TestSigner* s = cl.signers[pair.second];
            const uint256& commitment = leaf.sortedCommitments[ci][sortedIdx];
            uint256 msg = ComputeSegWitP2MRSignDigest(cl.suite, static_cast<unsigned char>(ci), commitment, spendDigest);
            bytes_t sig = s->Sign(msg);
            bytes_t item;
            item.push_back(sortedIdx);
            item.insert(item.end(), s->pk.begin(), s->pk.end());
            item.insert(item.end(), sig.begin(), sig.end());
            wit.stack.push_back(std::move(item));
        }
    }

    wit.stack.push_back(leaf.body);
    bytes_t cb;
    cb.push_back(SEGWIT_P2MR_LEAF_VERSION | 0x01);
    for (const uint256& sib : siblings) {
        cb.insert(cb.end(), sib.begin(), sib.end());
    }
    wit.stack.push_back(std::move(cb));
    if (annex) wit.stack.push_back(*annex);

    mtx.vin[nIn].scriptSig.clear();
    mtx.vin[nIn].scriptWitness = std::move(wit);
}

struct ExportCase {
    std::string name;
    CTransaction tx;
    std::vector<CTxOut> spentOutputs;
    uint256 genesisHash;
    unsigned int flags;
    bool expectedValid;
    int64_t expectedCost;
};

void MaybeExportJsonl(const std::vector<ExportCase>& cases)
{
    const char* path = std::getenv("SEGWIT_P2MR_EXPORT_JSONL");
    if (!path || !*path) return;
    std::ofstream out(path, std::ios::out | std::ios::trunc);
    BOOST_REQUIRE(out.is_open());
    for (const auto& c : cases) {
        CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
        ssTx << c.tx;
        out << "{\"name\":\"" << c.name << "\","
            << "\"tx_hex\":\"" << HexStr(ssTx.begin(), ssTx.end()) << "\","
            << "\"genesis_hex\":\"" << c.genesisHash.GetHex() << "\","
            << "\"flags\":" << c.flags << ","
            << "\"expected_valid\":" << (c.expectedValid ? "true" : "false") << ","
            << "\"expected_cost\":" << c.expectedCost << ","
            << "\"prevouts\":[";
        for (size_t i = 0; i < c.spentOutputs.size(); ++i) {
            if (i > 0) out << ",";
            out << "{\"value\":" << c.spentOutputs[i].nValue
                << ",\"script_hex\":\"" << HexStr(c.spentOutputs[i].scriptPubKey.begin(), c.spentOutputs[i].scriptPubKey.end()) << "\"}";
        }
        out << "]}\n";
    }
}

bool EvalSegWitSpend(const CTransaction& tx, unsigned int nIn,
                     const std::vector<CTxOut>& spentOutputs,
                     const uint256& genesisHash,
                     unsigned int flags, ScriptError* serror = nullptr)
{
    PrecomputedTransactionData txdata(tx, spentOutputs, genesisHash);
    TransactionSignatureChecker checker(&tx, nIn, spentOutputs[nIn].nValue, txdata);
    return VerifyScript(tx.vin[nIn].scriptSig, spentOutputs[nIn].scriptPubKey,
                        &tx.vin[nIn].scriptWitness, flags, checker, serror);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(segwit_p2mr_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bech32m_vectors)
{
    const uint256 root = uint256S("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    for (const std::string& hrp : {"doge", "tdoge", "rdoge"}) {
        std::string addr = bech32::EncodeSegWitP2MRAddress(hrp, root);
        BOOST_CHECK(!addr.empty());
        BOOST_CHECK(addr.rfind(hrp + "1z", 0) == 0);
        uint256 decoded;
        BOOST_CHECK(bech32::DecodeSegWitP2MRAddress(addr, hrp, decoded));
        BOOST_CHECK(decoded == root);
        // Wrong HRP rejected
        BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(addr, hrp == "rdoge" ? "doge" : "rdoge", decoded));
        // Mixed case rejected
        std::string mixed = addr;
        mixed[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(mixed[0])));
        BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(mixed, hrp, decoded));
        // Corrupted checksum rejected
        std::string bad = addr;
        bad.back() = (bad.back() == 'q') ? 'p' : 'q';
        BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(bad, hrp, decoded));
    }
    // Reject witness v0 and v1 and wrong length
    std::vector<uint8_t> badVerData(53, 0);
    badVerData[0] = 0;
    std::string v0 = bech32::Encode(bech32::Encoding::BECH32M, "rdoge", badVerData);
    uint256 dummy;
    BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(v0, "rdoge", dummy));
    badVerData[0] = 1;
    std::string v1 = bech32::Encode(bech32::Encoding::BECH32M, "rdoge", badVerData);
    BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(v1, "rdoge", dummy));
    // Reject Bech32 (non-Bech32m) encoding
    std::vector<uint8_t> v2data(53, 0);
    v2data[0] = 2;
    std::string legacyBech32 = bech32::Encode(bech32::Encoding::BECH32, "rdoge", v2data);
    BOOST_CHECK(!bech32::DecodeSegWitP2MRAddress(legacyBech32, "rdoge", dummy));
}

BOOST_AUTO_TEST_CASE(suites_multisig_musig2_hybrid_timelock_and_export)
{
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_REQUIRE(CheckSegWitP2MRBackends());

    const uint256 genesis = Params().GetConsensus(0).hashGenesisBlock;
    const unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_STRICTENC |
                               SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_NULLDUMMY |
                               SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;

    bytes_t sk1(32, 0x11), sk2(32, 0x22), sk3(32, 0x33), sk4(32, 0x44);
    SchnorrSigner schnorr1(sk1), schnorr2(sk2), schnorr3(sk3);
    MuSig2PairSigner musig2(sk1, sk2);
    ShrincsStatefulTestSigner shrincsSf(0x41);
#ifdef ENABLE_LIBOQS
    OQSCtxSigner mldsa1(SEGWIT_P2MR_SUITE_MLDSA, OQS_SIG_alg_ml_dsa_44);
    OQSCtxSigner mldsa2(SEGWIT_P2MR_SUITE_MLDSA, OQS_SIG_alg_ml_dsa_44);
    OQSCtxSigner mldsa3(SEGWIT_P2MR_SUITE_MLDSA, OQS_SIG_alg_ml_dsa_44);
    OQSCtxSigner slhdsa1(SEGWIT_P2MR_SUITE_SLHDSA, OQS_SIG_alg_slh_dsa_pure_sha2_128s);
#endif

    std::vector<ExportCase> exported;
    auto recordCase = [&](const std::string& name, const CTransaction& tx, const std::vector<CTxOut>& prevs,
                          unsigned int cflags, bool expected, int64_t cost, ScriptError expectedErr = SCRIPT_ERR_OK) {
        ScriptError err = SCRIPT_ERR_OK;
        bool ok = EvalSegWitSpend(tx, 0, prevs, genesis, cflags, &err);
        BOOST_CHECK_MESSAGE(ok == expected, name << " got ok=" << ok << " err=" << ScriptErrorString(err));
        if (!expected && expectedErr != SCRIPT_ERR_OK) {
            BOOST_CHECK_MESSAGE(err == expectedErr, name << " expected err=" << ScriptErrorString(expectedErr) << " got=" << ScriptErrorString(err));
        }
        int64_t decCost = 0;
        if (expected) {
            std::vector<unsigned char> prog(prevs[0].scriptPubKey.begin() + 2, prevs[0].scriptPubKey.end());
            BOOST_REQUIRE(ComputeSegWitP2MRInputCost(tx.vin[0].scriptWitness, prog, decCost));
            BOOST_CHECK_EQUAL(decCost, cost);
        }
        exported.push_back(ExportCase{name, tx, prevs, genesis, cflags, expected, cost});
    };

    auto makeTx = [&](const CScript& prevSpk, uint32_t nVersion = 2, uint32_t nLockTime = 0, uint32_t nSeq = 0xfffffffdU) {
        CMutableTransaction mtx;
        mtx.nVersion = static_cast<int32_t>(nVersion);
        mtx.nLockTime = nLockTime;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(uint256S("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 0);
        mtx.vin[0].nSequence = nSeq;
        mtx.vout.resize(1);
        mtx.vout[0].nValue = 90000000;
        mtx.vout[0].scriptPubKey = CScript() << OP_DUP << OP_HASH160 << bytes_t(20, 0x77) << OP_EQUALVERIFY << OP_CHECKSIG;
        std::vector<CTxOut> prevs = {CTxOut(100000000, prevSpk)};
        return std::make_pair(mtx, prevs);
    };

    // 1. Single BIP 340 Schnorr
    {
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&schnorr1}, {0}}});
        uint256 root = leaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root);
        recordCase("single_schnorr_valid", CTransaction(pair.first), pair.second, flags, true, 50);

        // Mutated signature
        CMutableTransaction bad = pair.first;
        bad.vin[0].scriptWitness.stack[1][33] ^= 0x01;
        recordCase("single_schnorr_bad_sig", CTransaction(bad), pair.second, flags, false, 0, SCRIPT_ERR_P2MR_SIG);

        // Control block without parity bit 0x01 MUST FAIL (anti-malleability)
        CMutableTransaction badParity = pair.first;
        badParity.vin[0].scriptWitness.stack.back()[0] = SEGWIT_P2MR_LEAF_VERSION;
        recordCase("control_block_bad_parity_fail", CTransaction(badParity), pair.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);
    }

    // 2. Real BIP 327 MuSig2 2-of-2 aggregated key
    {
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&musig2}, {0}}});
        uint256 root = leaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root);
        recordCase("musig2_2of2_valid", CTransaction(pair.first), pair.second, flags, true, 50);
    }

    // 3. 2-of-3 Schnorr threshold
    {
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 2, {&schnorr1, &schnorr2, &schnorr3}, {0, 2}}});
        uint256 root = leaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root);
        recordCase("schnorr_2of3_valid", CTransaction(pair.first), pair.second, flags, true, 100);

        // Duplicate key index in witness
        CMutableTransaction dup = pair.first;
        dup.vin[0].scriptWitness.stack[2] = dup.vin[0].scriptWitness.stack[1];
        recordCase("schnorr_2of3_dup_index", CTransaction(dup), pair.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);
    }

#ifdef ENABLE_LIBOQS
    // 4. Single ML-DSA-44 + 2-of-3 ML-DSA-44 + Hybrid (MuSig2 AND 2-of-3 ML-DSA-44)
    {
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MLDSA, 1, {&mldsa1}, {0}}});
        uint256 root = leaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root);
        recordCase("mldsa44_single_valid", CTransaction(pair.first), pair.second, flags, true, 100);
        BOOST_CHECK(IsSegWitP2MRWitnessStandard(pair.first.vin[0].scriptWitness, bytes_t(root.begin(), root.end())));

        // Hybrid: MuSig2 AND 2-of-3 ML-DSA-44
        BuiltLeaf hybrid = BuildLeaf(0, 0, 0, {
            {SEGWIT_P2MR_SUITE_MUSIG, 1, {&musig2}, {0}},
            {SEGWIT_P2MR_SUITE_MLDSA, 2, {&mldsa1, &mldsa2, &mldsa3}, {1, 2}},
        });
        uint256 hroot = hybrid.leafHash;
        auto hpair = makeTx(WitnessV2ScriptPubKey(hroot));
        SignSegWitP2MRInput(hpair.first, 0, hpair.second, genesis, hybrid, {}, hroot);
        recordCase("hybrid_musig2_and_mldsa_2of3_valid", CTransaction(hpair.first), hpair.second, flags, true, 250);
    }

    // 5. Merkle OR tree: Primary (ML-DSA-44) OR Backup (SLH-DSA-SHA2-128s) + MuSig2 AND SLH-DSA
    {
        BuiltLeaf primary = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MLDSA, 1, {&mldsa1}, {0}}});
        BuiltLeaf backup = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_SLHDSA, 1, {&slhdsa1}, {0}}});
        uint256 root = SegWitP2MRBranchHash(primary.leafHash, backup.leafHash);

        auto p1 = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(p1.first, 0, p1.second, genesis, primary, {backup.leafHash}, root);
        recordCase("merkle_or_primary_mldsa", CTransaction(p1.first), p1.second, flags, true, 100);

        auto p2 = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(p2.first, 0, p2.second, genesis, backup, {primary.leafHash}, root);
        recordCase("merkle_or_backup_slhdsa", CTransaction(p2.first), p2.second, flags, true, 800);
        BOOST_CHECK(IsSegWitP2MRWitnessStandard(p2.first.vin[0].scriptWitness, bytes_t(root.begin(), root.end())));

        // Wrong sibling
        CMutableTransaction badSib = p2.first;
        badSib.vin[0].scriptWitness.stack.back()[1] ^= 0x01;
        recordCase("merkle_wrong_sibling", CTransaction(badSib), p2.second, flags, false, 0, SCRIPT_ERR_P2MR_ROOT);
    }
#endif

    // 6. SHRINCS stateful + hybrid (MuSig2 AND SHRINCS)
    {
        BuiltLeaf sfLeaf = BuildLeaf(0, 0, 0, {
            {SEGWIT_P2MR_SUITE_MUSIG, 1, {&musig2}, {0}},
            {SEGWIT_P2MR_SUITE_SHRINCS, 1, {&shrincsSf}, {0}},
        });
        uint256 root = sfLeaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, sfLeaf, {}, root);
        recordCase("hybrid_musig2_and_shrincs_stateful", CTransaction(pair.first), pair.second, flags, true, 250);
    }

    // 7. CLTV & CSV timelock leaves
    {
        BuiltLeaf tlLeaf = BuildLeaf(
            SEGWIT_P2MR_FLAG_CLTV | SEGWIT_P2MR_FLAG_CSV, 500, 10,
            {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&schnorr1}, {0}}});
        uint256 root = tlLeaf.leafHash;

        auto okPair = makeTx(WitnessV2ScriptPubKey(root), 2, 500, 10);
        SignSegWitP2MRInput(okPair.first, 0, okPair.second, genesis, tlLeaf, {}, root);
        recordCase("timelock_cltv_csv_valid", CTransaction(okPair.first), okPair.second, flags, true, 50);

        auto badCltv = makeTx(WitnessV2ScriptPubKey(root), 2, 499, 10);
        SignSegWitP2MRInput(badCltv.first, 0, badCltv.second, genesis, tlLeaf, {}, root);
        recordCase("timelock_cltv_unsatisfied", CTransaction(badCltv.first), badCltv.second, flags, false, 0, SCRIPT_ERR_UNSATISFIED_LOCKTIME);

        auto badCsvVer = makeTx(WitnessV2ScriptPubKey(root), 1, 500, 10);
        SignSegWitP2MRInput(badCsvVer.first, 0, badCsvVer.second, genesis, tlLeaf, {}, root);
        recordCase("timelock_csv_v1_rejected", CTransaction(badCsvVer.first), badCsvVer.second, flags, false, 0, SCRIPT_ERR_UNSATISFIED_LOCKTIME);

        auto badCsvSeq = makeTx(WitnessV2ScriptPubKey(root), 2, 500, 9);
        SignSegWitP2MRInput(badCsvSeq.first, 0, badCsvSeq.second, genesis, tlLeaf, {}, root);
        recordCase("timelock_csv_unsatisfied", CTransaction(badCsvSeq.first), badCsvSeq.second, flags, false, 0, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
    }

    // 8. Sighash types (0x01, 0x02, 0x03, 0x81, 0x82, 0x83), explicit 0x00 fail, SINGLE out-of-range fail, annex
    {
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&schnorr1}, {0}}});
        uint256 root = leaf.leafHash;
        for (unsigned char ht : {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}) {
            auto pair = makeTx(WitnessV2ScriptPubKey(root));
            SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root, ht);
            recordCase(strprintf("sighash_0x%02x_valid", ht), CTransaction(pair.first), pair.second, flags, true, 50);
        }

        // Explicit 0x00 MUST FAIL
        auto explicitZero = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(explicitZero.first, 0, explicitZero.second, genesis, leaf, {}, root, 0x00);
        explicitZero.first.vin[0].scriptWitness.stack[0] = bytes_t{0x00};
        recordCase("sighash_explicit_0x00_fail", CTransaction(explicitZero.first), explicitZero.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);

        // Annex valid at consensus, nonstandard by policy
        bytes_t annex = {0x50, 0x01, 0x02, 0x03};
        auto annexPair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(annexPair.first, 0, annexPair.second, genesis, leaf, {}, root, 0x00, &annex);
        recordCase("annex_consensus_valid", CTransaction(annexPair.first), annexPair.second, flags, true, 50);
        BOOST_CHECK(!IsSegWitP2MRWitnessStandard(annexPair.first.vin[0].scriptWitness, bytes_t(root.begin(), root.end())));

        // 2-item witness ending in 0x50 MUST FAIL
        auto twoItemAnnex = makeTx(WitnessV2ScriptPubKey(root));
        twoItemAnnex.first.vin[0].scriptWitness.stack = {bytes_t{0x01}, bytes_t{0x50, 0xaa}};
        recordCase("annex_two_items_fail", CTransaction(twoItemAnnex.first), twoItemAnnex.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);
    }

    // 9. Fail-closed checks: SegWit v0 disabled, OP_2 wrong len, 0xc0 Tapscript, P2SH-nested SegWit, upgrade hooks
    {
        // SegWit v0 (20B & 32B) MUST FAIL
        CScript v0_20 = CScript() << OP_0 << bytes_t(20, 0x11);
        auto v0p = makeTx(v0_20);
        v0p.first.vin[0].scriptWitness.stack = {bytes_t(71, 0x30), bytes_t(33, 0x02)};
        recordCase("segwit_v0_disabled_fail", CTransaction(v0p.first), v0p.second, flags, false, 0, SCRIPT_ERR_WITNESS_V0_DISABLED);

        txnouttype wtype;
        BOOST_CHECK(!IsStandard(v0_20, wtype, true));

        // OP_2 <20-byte> MUST FAIL
        CScript v2_20 = CScript() << OP_2 << bytes_t(20, 0x22);
        auto v2bad = makeTx(v2_20);
        v2bad.first.vin[0].scriptWitness.stack = {bytes_t{}, bytes_t{0xd3}};
        recordCase("segwit_v2_wrong_len_fail", CTransaction(v2bad.first), v2bad.second, flags, false, 0, SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH);

        // Leaf version 0xc0 (Bitcoin Tapscript) MUST FAIL
        bytes_t dummyBody = {0x51};
        uint256 tapHash = SegWitP2MRLeafHash(0xc0, dummyBody);
        auto tapPair = makeTx(WitnessV2ScriptPubKey(tapHash));
        tapPair.first.vin[0].scriptWitness.stack = {bytes_t{}, dummyBody, bytes_t{0xc1}};
        recordCase("leaf_0xc0_tapscript_fail", CTransaction(tapPair.first), tapPair.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);

        // P2SH-nested OP_2 <32B> rejects witness
        CScript innerV2 = WitnessV2ScriptPubKey(tapHash);
        uint160 sh = Hash160(innerV2.begin(), innerV2.end());
        CScript p2shSpk = CScript() << OP_HASH160 << bytes_t(sh.begin(), sh.end()) << OP_EQUAL;
        auto p2shPair = makeTx(p2shSpk);
        p2shPair.first.vin[0].scriptSig = CScript() << bytes_t(innerV2.begin(), innerV2.end());
        p2shPair.first.vin[0].scriptWitness.stack = {bytes_t{0x01}};
        recordCase("p2sh_nested_witness_rejected", CTransaction(p2shPair.first), p2shPair.second, flags, false, 0, SCRIPT_ERR_WITNESS_UNEXPECTED);

        // Upgrade hook leaf version 0xd4 succeeds at consensus (nonstandard by policy)
        uint256 hookLeafHash = SegWitP2MRLeafHash(0xd4, dummyBody);
        auto hookPair = makeTx(WitnessV2ScriptPubKey(hookLeafHash));
        hookPair.first.vin[0].scriptWitness.stack = {bytes_t{}, dummyBody, bytes_t{0xd5}};
        recordCase("leaf_upgrade_hook_0xd4", CTransaction(hookPair.first), hookPair.second, flags, true, 0);
        BOOST_CHECK(!IsSegWitP2MRWitnessStandard(hookPair.first.vin[0].scriptWitness, bytes_t(hookLeafHash.begin(), hookLeafHash.end())));

        // Reserved suite 0x80 upgrade hook succeeds at consensus with cost 1000
        bytes_t resPk = {0xaa, 0xbb, 0xcc};
        bytes_t resSig = {0x01, 0x02, 0x03, 0x04};
        uint256 resCommit = SegWitP2MRKeyCommitment(0x80, resPk);
        bytes_t resBody = {0x00, 0x01, 0x80, 0x01, 0x01};
        resBody.insert(resBody.end(), resCommit.begin(), resCommit.end());
        uint256 resRoot = SegWitP2MRLeafHash(SEGWIT_P2MR_LEAF_VERSION, resBody);
        auto resPair = makeTx(WitnessV2ScriptPubKey(resRoot));
        bytes_t resItem = {0x00, static_cast<unsigned char>(resPk.size())};
        resItem.insert(resItem.end(), resPk.begin(), resPk.end());
        resItem.push_back(static_cast<unsigned char>(resSig.size()));
        resItem.insert(resItem.end(), resSig.begin(), resSig.end());
        resPair.first.vin[0].scriptWitness.stack = {bytes_t{}, resItem, resBody, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
        recordCase("reserved_suite_0x80_hook", CTransaction(resPair.first), resPair.second, flags, true, 1000);
        BOOST_CHECK(!IsSegWitP2MRWitnessStandard(resPair.first.vin[0].scriptWitness, bytes_t(resRoot.begin(), resRoot.end())));
    }

    // 10. Input cost budget ceiling (> 16,000 fails)
    {
        // Use 2 clauses of 9 distinct keys = 18 * 1000 = 18,000 > 16,000
        bytes_t body;
        body.push_back(0x00);
        body.push_back(2); // 2 clauses
        std::vector<bytes_t> items;
        for (int cl = 0; cl < 2; ++cl) {
            body.push_back(0x80);
            body.push_back(9);
            body.push_back(9);
            std::vector<std::pair<uint256, bytes_t>> pks;
            for (int j = 0; j < 9; ++j) {
                bytes_t pk = {static_cast<unsigned char>(cl * 16 + j)};
                pks.emplace_back(SegWitP2MRKeyCommitment(0x80, pk), pk);
            }
            std::sort(pks.begin(), pks.end(), [](const std::pair<uint256, bytes_t>& a, const std::pair<uint256, bytes_t>& b) {
                return std::memcmp(a.first.begin(), b.first.begin(), 32) < 0;
            });
            for (int j = 0; j < 9; ++j) {
                body.insert(body.end(), pks[j].first.begin(), pks[j].first.end());
                bytes_t it = {static_cast<unsigned char>(j), 1, pks[j].second[0], 1, 0xaa};
                items.push_back(it);
            }
        }
        uint256 root = SegWitP2MRLeafHash(SEGWIT_P2MR_LEAF_VERSION, body);
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        pair.first.vin[0].scriptWitness.stack.push_back(bytes_t{});
        for (auto& it : items) pair.first.vin[0].scriptWitness.stack.push_back(it);
        pair.first.vin[0].scriptWitness.stack.push_back(body);
        pair.first.vin[0].scriptWitness.stack.push_back(bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01});
        recordCase("budget_input_exceeded_fail", CTransaction(pair.first), pair.second, flags, false, 0, SCRIPT_ERR_P2MR_BUDGET);
    }

    // 11. SigCache positive hit check
    {
        InitSignatureCache();
        BuiltLeaf leaf = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&schnorr1}, {0}}});
        uint256 root = leaf.leafHash;
        auto pair = makeTx(WitnessV2ScriptPubKey(root));
        SignSegWitP2MRInput(pair.first, 0, pair.second, genesis, leaf, {}, root);
        CTransaction tx(pair.first);
        PrecomputedTransactionData txdata(tx, pair.second, genesis);
        CachingTransactionSignatureChecker storeChecker(&tx, 0, pair.second[0].nValue, true, txdata);
        ScriptError err = SCRIPT_ERR_OK;
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, pair.second[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, storeChecker, &err));
        CachingTransactionSignatureChecker lookupChecker(&tx, 0, pair.second[0].nValue, false, txdata);
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, pair.second[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, lookupChecker, &err));
    }

    MaybeExportJsonl(exported);
}

BOOST_AUTO_TEST_CASE(activation_bit9_state_machine)
{
    SelectParams(CBaseChainParams::REGTEST);
    UpdateRegtestSegWitP2MRDeployment(20, 60); // 2 windows: [20..39], [40..59]
    const Consensus::Params& params = Params().GetConsensus(0);

    // Build synthetic header chain of 71 blocks with 15 bit-9 votes in [40..59]
    std::vector<CBlockIndex> blocks(71);
    for (int h = 0; h < 71; ++h) {
        blocks[h].nHeight = h;
        blocks[h].pprev = (h == 0) ? nullptr : &blocks[h - 1];
        blocks[h].nVersion = 4 | (0x0062 << 16);
        if (h >= 40 && h < 55) {
            blocks[h].nVersion |= Consensus::SEGWIT_P2MR_SIGNAL_BIT;
        }
    }

    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[18], params).status, "defined"); // next=19 < 20
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[19], params).status, "started"); // next=20
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[39], params).status, "started"); // next=40 (0/20 in window 1)
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[58], params).status, "started"); // next=59 (15/19 so far, boundary at 60)
    SegWitP2MRState locked = GetSegWitP2MRState(&blocks[59], params); // next=60
    BOOST_CHECK_EQUAL(locked.status, "locked_in");
    BOOST_CHECK_EQUAL(locked.votes, 15);
    BOOST_CHECK_EQUAL(locked.height, 70); // 60 + delay 10
    BOOST_CHECK(!IsWitnessEnabled(&blocks[68], params)); // next=69 < 70
    BOOST_CHECK(IsWitnessEnabled(&blocks[69], params));  // next=70 >= 70
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[69], params).status, "active");

    // Reset regtest defaults
    UpdateRegtestSegWitP2MRDeployment(0, 0);
    UpdateRegtestSegWitP2MRHeight(std::numeric_limits<int>::max());
}

BOOST_AUTO_TEST_SUITE_END()
