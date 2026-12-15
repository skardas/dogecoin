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
            int wv = -1;
            std::vector<unsigned char> wp;
            if (prevs[0].scriptPubKey.IsWitnessProgram(wv, wp) && wv == 2 && wp.size() == 32) {
                BOOST_REQUIRE(ComputeSegWitP2MRInputCost(tx.vin[0].scriptWitness, wp, decCost));
            }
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

    // 12. SHRINCS Stateless (indicator = 255, 5777B, cost 750)
    {
        const bytes_t slPk = ParseHex("5555555555555555555555555555555538f452f2e872faf9f3640ed5f383b939e24e16b633716637d3e95ac616ac048d");
        const bytes_t slLeafBody = ParseHex("000104010192640e57ead6968ac30182f1738c8a12655ba988f452e29d27e82e53dfe82a75");
        const bytes_t slRootRaw = ParseHex("dd4e11e3136c301b3a310d44eaae5284e4d84c043c8d59aa860b7264e87f8cba");
        uint256 slRoot;
        std::memcpy(slRoot.begin(), slRootRaw.data(), 32);
        const bytes_t slSig = ParseHex(
            "ffd4810a6504722a9b94f7b72c525a297c286f5a350542e111c52bf4a6057dcb70b03713f7af95d7"
            "c69713e567439a572016d2a72104d5decc709eb7fc75a7bbf3ca78d3b82ccefd892d3c8e632718b1"
            "0a59fabf6d8968b43065ef3752394de0b491edd34d58228a8112d573dcd3e6b4ec19799352f1f010"
            "c9846f8d89a9b6df5e0a89e054b73acc53933d4737a30ba0c177e98f0aaced11cd1cf926e30715e0"
            "da76d0d9636acdff0171323ada578a7d0e9d9e8bde3044574341d19e0d210ee217049746ea1c7424"
            "3025a343080a4e930e11a6039e2f65848b5edc025225a5e3e4b9d94a70262fbb04a047550cde12ec"
            "9d3010930dceeaa54b75280d9c46c4815cd55da805c1dae52286e848c38d0aa6835b336a25801df9"
            "f543a60a0ab34e87ff09ea7369e68683b68c32cad8f6fc4ee3e4f27031fabab6e1a110a06518f35c"
            "3dd999eebbf2286c39eafbbac22900e55ed669e2e97e2ea9ee24ff2fc6a1d2fd563a0c744933a67d"
            "ee5ca33071504dc130ff7e4b667b6c1d28edd72385f443941d143c140167f8a0c83d58a204bc9f2d"
            "8da3c7b2d45a9a2e695b9efd14df7b8ac07264cf8646a267793bc95b3024d2ac263774345de61354"
            "c6578615968ad32e36da1391d7788a1017726a06ff1908b1ed981f2e77a7975657094d13ba3126c8"
            "1c7d064478e9616e6f417669fb8a8a122b1a56a3eff266d004fc38951914502f8378d4a93b3ffdfe"
            "4cf8a77fe66538761d3a70ab85a3e5be00da0c711d873e07d617df342fcbda56137f2b6db54aeff4"
            "71ea734ec83faabf5da9850d4ed59bf2fd07811257b901411d6ff78af80a379e4eded98ad9ea4367"
            "477ba49d279abe55d9ca1ee17a85259c40f824c8889bb94509592dea95bd14af0336352b910c6371"
            "dd036d864b0b6d29c82b6ead572e842391ee90a1b6987dece9a63d86448eed62d1016e0d02d9f77f"
            "4f383fb5e68dcd8e61fbcafeb5c4b1f2a3a57141732d0ceee052a593470d8f329e0179add5dc59ac"
            "64ea9167e48a5be75f5b977a6d37de7985920081c668ed482f2364fc1cbd03c739e7c37924bfa5e5"
            "84affbfb819aad565faa647479a25050e464a587e5bac88ed61d2d0e406071e88855408c0f9ab656"
            "8632582090b11d186af896881214465da35242444106f2805f8ba906c51fc26a1b050427be2a22ec"
            "1d973f6cd7e2a3462c95d0f065f4aee39f43e51b792719237fa0423970edd36a7c4bdcbf4d6d8773"
            "5f172ba5d0a95508a7dafe599f0e9d137242e349034d666150361daf3e2d152f90ba1a57c1b8fbea"
            "e393814f2d58d7e16b28ab86c42b5a4563accfae3afc5e400d452fc407c0cfcca6fe7fb1f5b4c825"
            "db52c49351bc653b3d69ef441be38ec50cee13b9e7849f9229918fdea3ce05b117423391a0e7e7d7"
            "cad8161246a82f2152fbed17b46d97fa22c12f69b58fac996f45a4cec2e5889f7dd4bd3ebeaf9d4a"
            "7577ec5595accc9c64950e74aa36cdc7c770a98e242a0d5cbeb621b091ac338bfc68620d4ac2ccd1"
            "cf985bda29d29ed7d7cf55aaf6ae2571f64b18c3812ebad8d9fdbd8cfd6df58eec0283fef0959817"
            "e0b748d7b8594c419d9723f15555d11f113833e47d0f3af1b77a3af6c73aa278157c971b1b804167"
            "fe796213c0e2215236af1e4290c97dd3074a49d713d8cee0c7a29e560374de74ae1f05c83e468e24"
            "4e336936ab690900ebba20d8393cb494b0cb3321e008ecd3588b6fd07a87e61dd2276231ec1d9bc3"
            "f1472c6c7bdd8f1c9492cad37ed55af80b6739b37b799ea7da897d7449abc69768921ab8441c3b32"
            "69ccbb5b0591cbc0c8adb99a52ac6faceaf99612f572457672f21879f8ceb07b4cd760052059c51c"
            "127c62d984efe3cc1fd01ab50850d51c8b33bbeea30f975124b48753c4a0d16d17fbb141596735cc"
            "ab855e44d7def8ab4bc9b8933dbe442c4cbe87902a4cdfd32ae53e6142ddae291790235dc52cf2e0"
            "1089a8e72bccbb72fddcf6382d188525d85cc098f3016f9ebcf31c2dc0f1dfabdb480bed1efdb97c"
            "71097be3e318ee03f01fed907c752f441b1c32fc9052355b17656e85d63726d84908b65a361e8b71"
            "f08d7d5ebfb474b19f1b3f3b88a5de05c795944fd39e9f2b236d2532ba53e1ac6c0cf5265beb192e"
            "ed75afbd70eebeff13d9de5352b3c46541249a2a3b139ed78446550577e72a882f390c300f596fe2"
            "a67b15889d7d381bfeecc60cdd184979bb5c358c880e4fe2464006d87ea5f03f4cc430346d3f0696"
            "0deb0a611f484685d3998627170f739506bac8f22708174e001154bc258375bc035405dddbb93b04"
            "e03679472e022ca2186d33d86c89d6de7336133456562dbdce31a4a821ab71dd129d6183ba33bcbd"
            "7f3c9616bf65306143211adf07007a1003e655d9451899792ba27dbcc4acf6c19e5b13bc0c5a8431"
            "aa4f5ba37561333a2826be51930905e93ddab6e3e7b697a56879ffe8485977d0e9a7a18aa2334f52"
            "ff079432cf8c8047876b21134e019586aaeb7f0e6033468ff91605ea36cc16907a528955b891e645"
            "239b9fb02b768c1fdff86b8709c4507eb398c957fb998de94cc2c3f20089aeac2e464f7d1a7f7272"
            "ecc23fc57147cba4ea7fe97d401d6365c96fb7716c4d56d208445580b36f924019c5b24c1c4bf4bf"
            "d9d90926e733b71d03bf3f0a627f9bef659b22d05a1d8a88f00f34a7c1efbab6db9917fe56ff583c"
            "9786f985a7e8fa8c66196076a51f3a2a38783e433a50073c46f37394dd667e6523b8df14266b351e"
            "0b3932fd76f23671551071bda644150679d7bc4082c32651e17247a262173950a93c580279d2377f"
            "034b74d78aba4e178eecca61bcf7710b63008dfa9b4b61207db2083311f580901b25c32797144f8a"
            "c9aae4f9459ef7c8efdcf91f05eb91e46660ea4f1b05f4927f590c8cd4b08afe54359c1436f1e988"
            "b0ced7cec31685c5ca50759deb26b3131ce6ceb7ef5cbfaf593ea7f9ee96caffe944422493623c7e"
            "139fc0ac193124a494cfc8da1c3def687d4f3b2eaeb38b0001585a1fbdc9a8fe56cc3284543dd00b"
            "39a17d07dcad10da9445859a034ec02fdf62aea97373435de1c5b76b2908d07de0499409b2ead035"
            "f201fab14d1203a7e73f8e5cb55cd860f0c49143d8a8a4d1a966658ebc3849f26cb0c2bc04dffeeb"
            "be3a245197b6f52ae0329bc95d96dd14ad0e9c2428839baabcdb56db8403dd67e74d02ff84ac119f"
            "94592bdfece79830da7f30c306fef54fc5bdfca4d6da77a406580e19a4185d2759c74a277828785e"
            "a13761630fa3784d7ff8d10d2860f5162ac27e1bb85c59937d9c5ca2fa2d5705f98018020d1d02c7"
            "08cd37960d3cad1b479def9e653c16ad18a0615650d248de3b32dc3b4d959da69e5c5f5f2ac56139"
            "46097d1cd5d414c08550d7dddf94b175fb449c11babb0e9af9565297715c8b4a3b82eb366fee96e7"
            "a735c04b82ea49f0898a921dbd3dc93100a55bd82ebd0cc719b2ef49aab855f2c072b8477306ed3a"
            "dfa6df3fb4c422079f46366b13e7e80660f0c16d019868b746d6c2249ed0fee76a178c9d046195b5"
            "c9ed19cf857a11aa084252edb14ef3cf2077d33816a5b1c444d6a0a58b6590cc3aca0f182f71cf51"
            "e589284b05cad479ecdf8c88809020a7b1164c20f95cd3546bc0082020acd954056f2376bfb753b2"
            "f0d01a575f60520b32d949c4e74dbb1f25f5f259f8b7a7e62032fa5fc0d50396bdd275ad87e65324"
            "1e8c84ee081d3293465f523d7b9abe78d3e0329c427440c0f5f68043685a547154e52a4373ad0501"
            "86900ba1c6a9803135556ae799b0c5af3222cea847bdfaf3444498e06dfdc202a0736ce673857f45"
            "1061c35626f8c7cf689cd8b9b600ea2e595692fd70bab20f623111ea939b5d391e30822b63cba58d"
            "c39f89b0bfb07c20b6358b4f0f2e4f939516dc1d3f30f0c87a57f6cfd90c0f7e15dabadcd3e1cb8a"
            "521a35391a87451de204e934f45ce016ec8e6ef3b31e6438ce80e8be29b2c88b3f585e6502a50e7e"
            "ce676446015068eb192520447487db661ec50af2e96ab728e765571052cc1fe420b35c35edeafa71"
            "b4183c98c907ee2773630591003cf96a789fbd2a4aec4d5fed1a6782db12c1bd932cf620bbcdb988"
            "7285e29d6ded0217ea68bc309539c1c3d00b386bb3eecc15fa6184ffdae3ced4ee0c3475488aa027"
            "dcb2992c86d0900954259cc54237aa296ce92bc54916c7d0322a7981a9c5a4253a68cd84d6e2190d"
            "0388b099ee730fb347be51c1938b9f9f227ce4ad2306b86913783fad3a219fd620f7c533c04d456e"
            "22877896457241476e0e01ae5aa3d877c0f412fdf3c47fab4fa4631f73d80801a54e8cf7e28e3c46"
            "c1dd6229a567aebc1a2f00a2901979b1caf6b000aa38231f08948021e09f93ac3a614b625eee1287"
            "930274348ebbc3a17251d571b421354df90445ec7fbe335b451e8bf2a007df3c694322eb3a0c793a"
            "c545c0590a2cd768eaf139de208ae223376e1f733a1d0ac2ca4caf0373a9e4c697291a1ec95e00ed"
            "b833bea988532e6586f065ca361627634735845a332681ab3f0856e53da64a462160999b217b9f59"
            "555b19980cd77c113d375a53411787e6267527990923455fb70b9af979ce4ef29f66dff072943055"
            "45b1c92b9bb415f55d54427dce89d248d9bc74c089f786591191ea7523062a881cc5548e69a482fd"
            "88b053ee67daa22aa533c619d3a9e77ec0af79e05d7dddb7abddc95792a03a87ffe77a55f389df3c"
            "8178d8fb0b3681b56ef044d5bb3e91d5643e7508308b385150c79fc954fa574115e512d5f7859680"
            "a762f45e4db749a9c710a2c6bb587eb14909d81ceb978ca3aba218b6fdba17b96374e9d773b42083"
            "b0f7e54aabb7496928219623b9752bc558b62f9ac93d74598125a7e8e3905583c11b472959075cb2"
            "aaf874a8602592d3d593cfac05fb218890654c64ef3c5bab06e8103f979cef44ef72728ed0406c36"
            "171f12afa38461200a67c0c7b2d76ca56ded3b3a30b2e5933750063f0b586eb64fd1f6acb833c697"
            "dcc40534b2ffbebff703048eab4147e68248064aafd48b3bf3d1cf9aab7e745364db9746c9ddc130"
            "b73ddac77e01cd9d7704530170c7f67e9109cdc871686e635afca93a7f1fa32e63a9041daca86dac"
            "8c1c8003c1aecc654d006f10c43fe6b681c1427f5fc888641a9b37cd4df33bbac0e91b425b7df8f7"
            "d45564f0758f62a29aec2c6f40072e5dffca5441e52e565366764fc77ba38f579b74d1c2917c93b2"
            "524fc05152d6facb2622921e83620bbd736bc1a098c1d6be1763563cde9f3928e5c9197ffdddc309"
            "134e84e4ae7c68919c2bd04397f2cdec9b454c687339639d20ab82057d65058a42ab8d196bc9f864"
            "f99ef6455a447a7f7e0c905bdb07a6ada8e334492aa34cb8d89e2d666f9f1a46c2d238cd2fb6389c"
            "6d67aa68c51b91f967c174e82e45aa08c85d7067e558c948687d954d1375500fb2005ffbf51061ff"
            "11f70013f42094f6ec2782a240d3d7f437264d051f7cee63dff7cde01dc53ce8b110b130ec6985cc"
            "46bdbb9a11146f74af2b3866523b1976201ef7f6fb59b72d05b48399e38251993085627b5327b98e"
            "f14d38456f3d99242be535ee2bced3cadfe4361804f5c56fdf79d6c9790f4549f99e7bb9a41230ec"
            "e4ce44f95adb430d49014c5f389521d6bdbc24401eb4212a80ca87dfe0a57c3c28f7ce50c784fcb3"
            "2110913c0964f187f533ada884a4ad08139334af939cd1f35d076553296fd6881a0bfb6294cb5fb6"
            "d3649d11c83b281bfcfa0183fff0ee7a39aa93a6ac967930951a56c9693e2f48ad7e923231ec2d1c"
            "09cfa8ecac4dcdfdd7b2373cce4c172b8cb2d20e97def72c636a51b47d3421492c30524fcf579e82"
            "e9a29dafc9b54e0a21239c34887b34f769af2ba1f83e4f220fe85594b577f7aeb84d0275fc29b281"
            "3478bad5a1094db0cd78ec6e39f10b2915664c037497806d2557db7ddce45b82438fb203743886bd"
            "4815fe32d308086e05b9daed3e05ab3d30b369c240f699f1d840a0466ad45d93d0a890e217886783"
            "fbcf256560fc12581528508105b7e1f2d1fbdd0c8fa92e1e1037d524fb1f1262029c2527b88af97b"
            "6788c974c962ceaa67ba05f90a7e6dcf9acbeb4e0a9950f5e9939bbaeea1948961fcf773cc52daba"
            "19065aa5c2566b0f75435e4364a0c19c8d14c5aab95a80b23f94392d8170d2de19ea19dc5b14a608"
            "eb8f061958b928ee7afaa24d32c86ce006d4b1005d998f1c20070874500a037485b3f068b230d6bb"
            "3fd25d2d62f7d9fb29834d895d9829709bce65a4fcc7cc9eff458b83b11c2cd4bc71f923461918b2"
            "c9841fff9073ca3a139dcd890dcaea5724301ac39125f28727decd48f9d22fbcda52919f3ff4611b"
            "772cd0cdb6e89a21093679180ba915a3e750cbf5281a80ddc2d728eb90441cce41b94a46a853a9a4"
            "66f29fcb1affa77bff79690b13455e63e10f5790541da05f31f88766b9dfe42c5221181341416619"
            "cdc0cf4905b05044fb1bb9a9e98fc1515cc923419b586f452e444a870c9924ee874cf854f7e4434e"
            "80b87809964fa964a23b83dc2b7b240047e8c9d15d8ed5416f0ba186c870d365a4c7b2faab52d29a"
            "65982488ea6f13d79e943e65cf4c7cfac62f7e3e9a5e5c4d4ba2a577f6b81bb899468ea3b48f4756"
            "0399a0bd5642c45f01eb07015f61e8fcd20651d315aafc0311f101b64cbf492663156dabf00f581d"
            "bbc4d2ebb652085a32f5b80c2ad648acb65db8f2053edff9f33b2d801440ac7e64a0c5acaadd1e43"
            "017dcf83e83f598b09554a5cb9647c92ce7579c6e933906ca95c56a10572d4f2017828f68f472782"
            "a247b100ca4ca12de4168ce6eebfdd10bd71b0e57be67334e15fdb7208cffab8e80571293b86843a"
            "1b8c52d7c1d4137adfd5f5f89264eb38cc1aa62a7cc7e275376c6a7a7d6e78ea6790dec8ebfaf2cc"
            "605e4978acf872e76adf8d19108c86d9e4f00f5c1564b736585253eb9a1adf21c2b171012e191b79"
            "32ed64063b77346eff9f17d50b90527ae2b856bbdaaa36261ca7ce19a6bb037e9442172984ed94ff"
            "7144a30b61b5d4af647298a3a727e18fab76ebf7e8d262ab6df67996e915ff972a71f3bcde644399"
            "756f9b921886e27860b606b49cad626f28752605f42acc2a97980f3998b02ad8d3178f41042c54ae"
            "8962bbc95082eaecb56f1082b0ba859fe2283e9536b89a47592aa551a2466938e2f8c32dc7aa8159"
            "0a88aebc185facf3db7cd8e4c33481f8fc86f6921a8534f74d0fab42db8ceb6dba28e5fb9f28fe57"
            "dd456ec2dc60f9a6e675d5b8cdd337c0887793bb8b5b5a0af29688a82e6e3bce0a5c215b885f4403"
            "eb4b3d031e2074e304ebd2b382233915d6ba0489114389898012424ada0878b018f78828e8ddac19"
            "ae958b2a96c0ca89a3115323a78132b588e1fbcb95584fad32b91bd9c8a3a432abf681833d451b47"
            "ea130f54b40c473944e47fd9ef0ea93ed0394ffc7c558cf5f93bbb313c18434f4a8a52fcc701ee05"
            "6e4deeeb4e2890cfc7bbf47709450ff8b2d2ef4904fa230a783adf5df52fb5e31bcb30603c125914"
            "cf806489ea282fe297ca8c68842cf9213843d1df5c47b7ce69244850395fcc6c1903bec7f533f1b0"
            "98f56c46dfcadac8f46db4b594f115aafbdfe23a85bd49deb33a971bfc32139180164cdf207e8b9e"
            "252259d4be0bbb55d515efe83513e09910932fb072c88d42abd308a0b0dd12210442a3d0cf656c39"
            "5ff2121dae68e2bbfdd25543e932f86bdb264c90f6a7bba393dafc24ba3c403541fc216421dd675f"
            "776480a7354d293cfa3a4c317337a8e92524f3fb62ef36845ad7342d79cf7fa6a805d04bc0a15f3a"
            "43c308f0243306ce08bf209b77d2ef99860b9583f4ace94d597ac62f4829d8f1777a60fa3e2a2e1c"
            "74cad049d9a1736d48822be71c6012541719ec56636a454bc528ccb9f72e7556d35b3bbf420d467a"
            "353a2d6eee9a4b28c38981c26d192744b907eab7d256e7ee43878001934df8542300401f08cb7a53"
            "1e1451422069a6ce60af42669489a5ebbd82a0ce9a603445100bc2c8a38473e0c0218ddb9c740929"
            "f9e2af046ab8e51ec79f64fceafa4ad0814ffbcb3376c45de460df23899a279dbc4ea4b23119f547"
            "c77b8036584b55ccd0794a38c13748fe95");
        auto pair = makeTx(WitnessV2ScriptPubKey(slRoot));
        bytes_t item = {0x00};
        item.insert(item.end(), slPk.begin(), slPk.end());
        item.insert(item.end(), slSig.begin(), slSig.end());
        pair.first.vin[0].scriptWitness.stack = {bytes_t{}, item, slLeafBody, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
        recordCase("shrincs_stateless_valid", CTransaction(pair.first), pair.second, flags, true, 750);

        CMutableTransaction badSl = pair.first;
        badSl.vin[0].scriptWitness.stack[1][100] ^= 0x01;
        recordCase("shrincs_stateless_bad_sig", CTransaction(badSl), pair.second, flags, false, 0, SCRIPT_ERR_P2MR_SIG);
    }

    // 13. Witness item boundary (8192 ok vs 8193 fail)
    {
        bytes_t pk = {0x42};
        uint256 cm = SegWitP2MRKeyCommitment(0x80, pk);
        bytes_t body = {0x00, 0x01, 0x80, 0x01, 0x01};
        body.insert(body.end(), cm.begin(), cm.end());
        uint256 root = SegWitP2MRLeafHash(SEGWIT_P2MR_LEAF_VERSION, body);

        auto okPair = makeTx(WitnessV2ScriptPubKey(root));
        bytes_t item8192 = {0x00, 0x01, 0x42, 0xfd, 0xfa, 0x1f}; // 6 + 8186 = 8192 bytes
        item8192.insert(item8192.end(), 8186, 0xab);
        okPair.first.vin[0].scriptWitness.stack = {bytes_t{}, item8192, body, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
        recordCase("witness_item_8192_ok", CTransaction(okPair.first), okPair.second, flags, true, 1000);

        auto failPair = makeTx(WitnessV2ScriptPubKey(root));
        bytes_t item8193 = {0x00, 0x01, 0x42, 0xfd, 0xfb, 0x1f}; // 6 + 8187 = 8193 bytes
        item8193.insert(item8193.end(), 8187, 0xab);
        failPair.first.vin[0].scriptWitness.stack = {bytes_t{}, item8193, body, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
        recordCase("witness_item_8193_fail", CTransaction(failPair.first), failPair.second, flags, false, 0, SCRIPT_ERR_PUSH_SIZE);
    }

    // 14. Upgradable witness programs (OP_1, OP_16)
    {
        CScript v1Spk = CScript() << OP_1 << bytes_t(32, 0x77);
        auto v1Pair = makeTx(v1Spk);
        v1Pair.first.vin[0].scriptWitness.stack = {bytes_t{0x01}};
        recordCase("witness_v1_hook_ok", CTransaction(v1Pair.first), v1Pair.second, flags, true, 0);
        recordCase("witness_v1_discouraged_fail", CTransaction(v1Pair.first), v1Pair.second,
                   flags | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, false, 0,
                   SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);

        CScript v16Spk = CScript() << OP_16 << bytes_t(20, 0x88);
        auto v16Pair = makeTx(v16Spk);
        v16Pair.first.vin[0].scriptWitness.stack = {bytes_t{0x01}};
        recordCase("witness_v16_hook_ok", CTransaction(v16Pair.first), v16Pair.second, flags, true, 0);
    }

    // 15. Negative edge cases on 0xd2 leaf, witness, sighash, commitments, depth
    {
        BuiltLeaf base = BuildLeaf(0, 0, 0, {{SEGWIT_P2MR_SUITE_MUSIG, 1, {&schnorr1}, {0}}});
        uint256 baseRoot = base.leafHash;

        // Non-empty scriptSig on witness output
        auto ssigPair = makeTx(WitnessV2ScriptPubKey(baseRoot));
        SignSegWitP2MRInput(ssigPair.first, 0, ssigPair.second, genesis, base, {}, baseRoot);
        ssigPair.first.vin[0].scriptSig = CScript() << OP_1;
        recordCase("script_sig_nonempty_fail", CTransaction(ssigPair.first), ssigPair.second, flags, false, 0, SCRIPT_ERR_WITNESS_MALLEATED);

        // Commitment mismatch (wrong pubkey bytes with matching length)
        auto cmBad = makeTx(WitnessV2ScriptPubKey(baseRoot));
        SignSegWitP2MRInput(cmBad.first, 0, cmBad.second, genesis, base, {}, baseRoot);
        cmBad.first.vin[0].scriptWitness.stack[1][1] ^= 0xff;
        recordCase("key_commitment_mismatch_fail", CTransaction(cmBad.first), cmBad.second, flags, false, 0, SCRIPT_ERR_P2MR_COMMITMENT);

        // SIGHASH_SINGLE out of bounds (vout empty, nIn = 0)
        bytes_t sigWithPk1 = {0x00};
        sigWithPk1.insert(sigWithPk1.end(), schnorr1.pk.begin(), schnorr1.pk.end());
        sigWithPk1.resize(97, 0x00);

        auto singleOob = makeTx(WitnessV2ScriptPubKey(baseRoot));
        singleOob.first.vout.clear();
        singleOob.first.vin[0].scriptWitness.stack = {bytes_t{0x03}, sigWithPk1, base.body, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
        recordCase("sighash_single_oob_fail", CTransaction(singleOob.first), singleOob.second, flags, false, 0, SCRIPT_ERR_P2MR_SIG);

        // Merkle depth 129 > 128
        auto depthPair = makeTx(WitnessV2ScriptPubKey(baseRoot));
        bytes_t cb129 = {SEGWIT_P2MR_LEAF_VERSION | 0x01};
        cb129.insert(cb129.end(), 129 * 32, 0x11);
        depthPair.first.vin[0].scriptWitness.stack = {bytes_t{}, bytes_t(97, 0x00), base.body, cb129};
        recordCase("merkle_depth_129_fail", CTransaction(depthPair.first), depthPair.second, flags, false, 0, SCRIPT_ERR_P2MR_WITNESS);

        // Helper for raw leaf bodies
        auto rawLeafCase = [&](const std::string& cname, const bytes_t& body, const bytes_t& sigItem, ScriptError expErr) {
            uint256 r = SegWitP2MRLeafHash(SEGWIT_P2MR_LEAF_VERSION, body);
            auto p = makeTx(WitnessV2ScriptPubKey(r));
            p.first.vin[0].scriptWitness.stack = {bytes_t{}, sigItem, body, bytes_t{SEGWIT_P2MR_LEAF_VERSION | 0x01}};
            recordCase(cname, CTransaction(p.first), p.second, flags, false, 0, expErr);
        };

        bytes_t dummySig97(97, 0x00);
        bytes_t c1(schnorr1.pk.begin(), schnorr1.pk.end());
        uint256 cm1 = SegWitP2MRKeyCommitment(SEGWIT_P2MR_SUITE_MUSIG, c1);
        uint256 cm2 = SegWitP2MRKeyCommitment(SEGWIT_P2MR_SUITE_MUSIG, bytes_t(schnorr2.pk.begin(), schnorr2.pk.end()));

        // Unknown leaf flags (0x04)
        bytes_t badFlags = base.body;
        badFlags[0] = 0x04;
        rawLeafCase("leaf_unknown_flags_fail", badFlags, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // clause_count = 0
        rawLeafCase("leaf_clause_count_0_fail", {0x00, 0x00}, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // clause_count = 9 (> 8)
        bytes_t cc9 = {0x00, 0x09};
        for (int i = 0; i < 9; ++i) {
            cc9.push_back(0x01); cc9.push_back(0x01); cc9.push_back(0x01);
            cc9.insert(cc9.end(), cm1.begin(), cm1.end());
        }
        rawLeafCase("leaf_clause_count_9_fail", cc9, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // n = 17 (> 16)
        bytes_t n17 = {0x00, 0x01, 0x01, 0x01, 17};
        for (int i = 0; i < 17; ++i) {
            uint256 cm = SegWitP2MRKeyCommitment(0x80, bytes_t{static_cast<unsigned char>(i)});
            n17.insert(n17.end(), cm.begin(), cm.end());
        }
        rawLeafCase("leaf_n_gt_16_fail", n17, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // k = 2 > n = 1
        bytes_t kgt = {0x00, 0x01, 0x01, 0x02, 0x01};
        kgt.insert(kgt.end(), cm1.begin(), cm1.end());
        rawLeafCase("leaf_k_gt_n_fail", kgt, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // Trailing byte in leaf body
        bytes_t trail = base.body;
        trail.push_back(0xff);
        rawLeafCase("leaf_trailing_bytes_fail", trail, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // Unsorted commitments & duplicate commitments
        const uint256& lo = (std::memcmp(cm1.begin(), cm2.begin(), 32) < 0) ? cm1 : cm2;
        const uint256& hi = (std::memcmp(cm1.begin(), cm2.begin(), 32) < 0) ? cm2 : cm1;
        bytes_t unsort = {0x00, 0x01, 0x01, 0x01, 0x02};
        unsort.insert(unsort.end(), hi.begin(), hi.end());
        unsort.insert(unsort.end(), lo.begin(), lo.end());
        rawLeafCase("leaf_unsorted_commitments_fail", unsort, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        bytes_t dupCm = {0x00, 0x01, 0x01, 0x01, 0x02};
        dupCm.insert(dupCm.end(), lo.begin(), lo.end());
        dupCm.insert(dupCm.end(), lo.begin(), lo.end());
        rawLeafCase("leaf_duplicate_commitments_fail", dupCm, dummySig97, SCRIPT_ERR_P2MR_WITNESS);

        // Unknown suite 0x05
        bytes_t sw05 = {0x00, 0x01, 0x05, 0x01, 0x01};
        sw05.insert(sw05.end(), cm1.begin(), cm1.end());
        rawLeafCase("leaf_unknown_suite_0x05_fail", sw05, dummySig97, SCRIPT_ERR_P2MR_SUITE);

        // CSV disable flag bit 31 in leaf
        bytes_t csvDis = {0x02, 0x01, 0x00, 0x00, 0x80, 0x01, 0x01, 0x01, 0x01};
        csvDis.insert(csvDis.end(), cm1.begin(), cm1.end());
        rawLeafCase("leaf_csv_disable_bit_fail", csvDis, sigWithPk1, SCRIPT_ERR_P2MR_WITNESS);

        // Reserved suite 0x80 with empty signature (sig_len = 0)
        bytes_t resPk = {0xaa};
        uint256 resCm = SegWitP2MRKeyCommitment(0x80, resPk);
        bytes_t resBody = {0x00, 0x01, 0x80, 0x01, 0x01};
        resBody.insert(resBody.end(), resCm.begin(), resCm.end());
        rawLeafCase("reserved_suite_empty_sig_fail", resBody, {0x00, 0x01, 0xaa, 0x00}, SCRIPT_ERR_P2MR_SUITE);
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

    // Expiry "failed" when fewer than 15 votes in both windows
    for (int h = 40; h < 55; ++h) blocks[h].nVersion &= ~Consensus::SEGWIT_P2MR_SIGNAL_BIT;
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[59], params).status, "failed");
    BOOST_CHECK(!IsWitnessEnabled(&blocks[59], params));

    // Fixed-height regtest activation mode
    UpdateRegtestSegWitP2MRDeployment(0, 0);
    UpdateRegtestSegWitP2MRHeight(50);
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[48], params).status, "defined");
    BOOST_CHECK(!IsWitnessEnabled(&blocks[48], params));
    BOOST_CHECK_EQUAL(GetSegWitP2MRState(&blocks[49], params).status, "active");
    BOOST_CHECK(IsWitnessEnabled(&blocks[49], params));

    // Reset regtest defaults
    UpdateRegtestSegWitP2MRDeployment(0, 0);
    UpdateRegtestSegWitP2MRHeight(std::numeric_limits<int>::max());
}

BOOST_AUTO_TEST_SUITE_END()
