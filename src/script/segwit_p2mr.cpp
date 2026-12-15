// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/segwit_p2mr.h"

#include "consensus/consensus.h"
#include "crypto/sha256.h"
#include "pubkey.h"
#include "script/shrincs.h"
#include "serialize.h"
#include "streams.h"
#include "utilstrencodings.h"
#include "version.h"

#include <algorithm>
#include <cstring>
#include <memory>

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

namespace
{

const char* SEGWIT_P2MR_CONTEXT = "dogecoin/segwit-p2mr/v1";

inline bool SetP2MRError(ScriptError* serror, ScriptError err)
{
    if (serror) *serror = err;
    return false;
}

void WriteCompactSizeVec(std::vector<unsigned char>& out, uint64_t n)
{
    CVectorWriter ss(SER_NETWORK, PROTOCOL_VERSION, out, out.size());
    WriteCompactSize(ss, n);
}

bool ReadCompactSizeSlice(const unsigned char*& p, const unsigned char* end, uint64_t& out)
{
    if (p >= end) return false;
    unsigned char ch = *p++;
    if (ch < 253) {
        out = ch;
        return true;
    } else if (ch == 253) {
        if (end - p < 2) return false;
        uint16_t v = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        p += 2;
        if (v < 253) return false;
        out = v;
        return true;
    } else if (ch == 254) {
        if (end - p < 4) return false;
        uint32_t v = static_cast<uint32_t>(p[0]) |
                     (static_cast<uint32_t>(p[1]) << 8) |
                     (static_cast<uint32_t>(p[2]) << 16) |
                     (static_cast<uint32_t>(p[3]) << 24);
        p += 4;
        if (v < 0x10000) return false;
        out = v;
        return true;
    } else {
        if (end - p < 8) return false;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
        p += 8;
        if (v < 0x100000000ULL) return false;
        out = v;
        return true;
    }
}

void WriteU32LE(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

void WriteU64LE(std::vector<unsigned char>& out, uint64_t v)
{
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xff));
}

bool IsEnforcedSuite(unsigned char suite)
{
    return suite == SEGWIT_P2MR_SUITE_MUSIG ||
           suite == SEGWIT_P2MR_SUITE_MLDSA ||
           suite == SEGWIT_P2MR_SUITE_SLHDSA ||
           suite == SEGWIT_P2MR_SUITE_SHRINCS;
}

bool IsReservedSuite(unsigned char suite)
{
    return suite >= 0x80;
}

struct ParsedClause
{
    unsigned char suite = 0;
    unsigned char k = 0;
    unsigned char n = 0;
    std::vector<uint256> commitments;
};

struct ParsedLeaf
{
    unsigned char flags = 0;
    uint32_t cltv = 0;
    uint32_t csv = 0;
    std::vector<ParsedClause> clauses;
};

struct ParsedSigner
{
    unsigned char clauseIndex = 0;
    unsigned char suite = 0;
    uint256 commitment;
    std::vector<unsigned char> pk;
    std::vector<unsigned char> sig;
    int64_t cost = 0;
};

struct ParsedSpend
{
    bool isUpgradeHook = false;
    bool hasAnnex = false;
    std::vector<unsigned char> annex;
    unsigned char leafVersion = 0;
    uint256 leafHash;
    uint256 root;
    unsigned char hashType = 0;
    ParsedLeaf leaf;
    std::vector<ParsedSigner> signers;
    int64_t totalCost = 0;
};

bool ParseLeafBody(const std::vector<unsigned char>& body, ParsedLeaf& out, ScriptError* serror)
{
    const unsigned char* p = body.data();
    const unsigned char* end = body.data() + body.size();
    if (p >= end) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);

    out.flags = *p++;
    if ((out.flags & 0xfc) != 0) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);

    if (out.flags & SEGWIT_P2MR_FLAG_CLTV) {
        if (end - p < 4) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        out.cltv = static_cast<uint32_t>(p[0]) |
                   (static_cast<uint32_t>(p[1]) << 8) |
                   (static_cast<uint32_t>(p[2]) << 16) |
                   (static_cast<uint32_t>(p[3]) << 24);
        p += 4;
    }
    if (out.flags & SEGWIT_P2MR_FLAG_CSV) {
        if (end - p < 4) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        out.csv = static_cast<uint32_t>(p[0]) |
                  (static_cast<uint32_t>(p[1]) << 8) |
                  (static_cast<uint32_t>(p[2]) << 16) |
                  (static_cast<uint32_t>(p[3]) << 24);
        p += 4;
    }

    if (p >= end) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    unsigned char clauseCount = *p++;
    if (clauseCount < 1 || clauseCount > 8) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);

    out.clauses.clear();
    out.clauses.reserve(clauseCount);
    for (unsigned char c = 0; c < clauseCount; ++c) {
        if (end - p < 3) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        ParsedClause cl;
        cl.suite = *p++;
        cl.k = *p++;
        cl.n = *p++;
        if (!IsEnforcedSuite(cl.suite) && !IsReservedSuite(cl.suite)) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
        }
        if (cl.k < 1 || cl.n < cl.k || cl.n > 16) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        }
        if (end - p < static_cast<ptrdiff_t>(cl.n) * 32) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        }
        cl.commitments.resize(cl.n);
        for (unsigned char j = 0; j < cl.n; ++j) {
            std::memcpy(cl.commitments[j].begin(), p, 32);
            p += 32;
            if (j > 0 && std::memcmp(cl.commitments[j - 1].begin(), cl.commitments[j].begin(), 32) >= 0) {
                return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
            }
        }
        out.clauses.push_back(std::move(cl));
    }

    if (p != end) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    return true;
}

bool ParseWitnessSpend(const CScriptWitness& witness,
                       const std::vector<unsigned char>& program32,
                       ParsedSpend& out,
                       ScriptError* serror)
{
    if (program32.size() != 32) return SetP2MRError(serror, SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH);
    for (const auto& item : witness.stack) {
        if (item.size() > MAX_SEGWIT_P2MR_WITNESS_ITEM) {
            return SetP2MRError(serror, SCRIPT_ERR_PUSH_SIZE);
        }
    }

    size_t stackCount = witness.stack.size();
    if (stackCount == 2 && !witness.stack.back().empty() && witness.stack.back()[0] == 0x50) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    }
    if (stackCount >= 3 && !witness.stack.back().empty() && witness.stack.back()[0] == 0x50) {
        out.hasAnnex = true;
        out.annex = witness.stack.back();
        --stackCount;
    }
    if (stackCount < 2) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);

    const std::vector<unsigned char>& controlBlock = witness.stack[stackCount - 1];
    const std::vector<unsigned char>& leafBody = witness.stack[stackCount - 2];

    if (controlBlock.empty() || ((controlBlock.size() - 1) % 32) != 0) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    }
    size_t depth = (controlBlock.size() - 1) / 32;
    if (depth > 128) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    if ((controlBlock[0] & 0x01) != 0x01) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);

    out.leafVersion = controlBlock[0] & 0xfe;
    out.leafHash = SegWitP2MRLeafHash(out.leafVersion, leafBody);
    uint256 current = out.leafHash;
    for (size_t i = 0; i < depth; ++i) {
        uint256 sibling;
        std::memcpy(sibling.begin(), controlBlock.data() + 1 + 32 * i, 32);
        current = SegWitP2MRBranchHash(current, sibling);
    }
    if (std::memcmp(current.begin(), program32.data(), 32) != 0) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_ROOT);
    }
    out.root = current;

    if (out.leafVersion == SEGWIT_P2MR_TAPSCRIPT_LEAF_VERSION) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    }
    if (out.leafVersion != SEGWIT_P2MR_LEAF_VERSION) {
        out.isUpgradeHook = true;
        out.totalCost = 0;
        return true;
    }

    if (!ParseLeafBody(leafBody, out.leaf, serror)) return false;

    size_t expectedSigners = 0;
    for (const auto& cl : out.leaf.clauses) expectedSigners += cl.k;
    if (stackCount - 2 != 1 + expectedSigners) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    }

    const std::vector<unsigned char>& htItem = witness.stack[0];
    if (htItem.empty()) {
        out.hashType = 0x00;
    } else if (htItem.size() == 1) {
        unsigned char ht = htItem[0];
        if (ht != 0x01 && ht != 0x02 && ht != 0x03 && ht != 0x81 && ht != 0x82 && ht != 0x83) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        }
        out.hashType = ht;
    } else {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
    }

    size_t argPos = 1;
    out.signers.clear();
    out.signers.reserve(expectedSigners);
    out.totalCost = 0;

    for (size_t ci = 0; ci < out.leaf.clauses.size(); ++ci) {
        const ParsedClause& cl = out.leaf.clauses[ci];
        int prevKeyIdx = -1;
        for (unsigned char si = 0; si < cl.k; ++si) {
            const std::vector<unsigned char>& item = witness.stack[argPos++];
            if (item.empty()) return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
            const unsigned char keyIndex = item[0];
            if (keyIndex >= cl.n || static_cast<int>(keyIndex) <= prevKeyIdx) {
                return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
            }
            prevKeyIdx = keyIndex;

            ParsedSigner ps;
            ps.clauseIndex = static_cast<unsigned char>(ci);
            ps.suite = cl.suite;

            if (IsEnforcedSuite(cl.suite)) {
                size_t pkLen = 0;
                size_t sigLen = 0;
                int64_t cost = 0;
                if (cl.suite == SEGWIT_P2MR_SUITE_MUSIG) {
                    pkLen = 32;
                    sigLen = 64;
                    cost = SEGWIT_P2MR_COST_MUSIG;
                } else if (cl.suite == SEGWIT_P2MR_SUITE_MLDSA) {
                    pkLen = 1312;
                    sigLen = 2420;
                    cost = SEGWIT_P2MR_COST_MLDSA;
                } else if (cl.suite == SEGWIT_P2MR_SUITE_SLHDSA) {
                    pkLen = 32;
                    sigLen = 7856;
                    cost = SEGWIT_P2MR_COST_SLHDSA;
                } else if (cl.suite == SEGWIT_P2MR_SUITE_SHRINCS) {
                    pkLen = 48;
                    if (item.size() < 1 + pkLen + 1) {
                        return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
                    }
                    const unsigned char indicator = item[1 + pkLen];
                    sigLen = ShrincsSignatureSize(indicator);
                    cost = (indicator == 255) ? SEGWIT_P2MR_COST_SHRINCS_STATELESS
                                              : SEGWIT_P2MR_COST_SHRINCS_STATEFUL;
                }
                if (item.size() != 1 + pkLen + sigLen) {
                    return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
                }
                ps.pk.assign(item.begin() + 1, item.begin() + 1 + pkLen);
                ps.sig.assign(item.begin() + 1 + pkLen, item.end());
                ps.cost = cost;
            } else {
                const unsigned char* p = item.data() + 1;
                const unsigned char* end = item.data() + item.size();
                uint64_t pkLen = 0, sigLen = 0;
                if (!ReadCompactSizeSlice(p, end, pkLen) || pkLen > static_cast<uint64_t>(end - p)) {
                    return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
                }
                ps.pk.assign(p, p + pkLen);
                p += pkLen;
                if (!ReadCompactSizeSlice(p, end, sigLen) || sigLen == 0 || sigLen > static_cast<uint64_t>(end - p)) {
                    return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
                }
                ps.sig.assign(p, p + sigLen);
                p += sigLen;
                if (p != end) return SetP2MRError(serror, SCRIPT_ERR_P2MR_SUITE);
                ps.cost = SEGWIT_P2MR_COST_RESERVED;
            }

            ps.commitment = SegWitP2MRKeyCommitment(cl.suite, ps.pk);
            if (ps.commitment != cl.commitments[keyIndex]) {
                return SetP2MRError(serror, SCRIPT_ERR_P2MR_COMMITMENT);
            }
            if (!AddSegWitP2MRCost(out.totalCost, ps.cost, MAX_SEGWIT_P2MR_INPUT_COST)) {
                return SetP2MRError(serror, SCRIPT_ERR_P2MR_BUDGET);
            }
            out.signers.push_back(std::move(ps));
        }
    }

    return true;
}

#ifdef ENABLE_LIBOQS
const OQS_SIG* SegWitOQSBackend(unsigned char suite)
{
    using Handle = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;
    if (suite == SEGWIT_P2MR_SUITE_MLDSA) {
        static const Handle mldsa(OQS_SIG_new(OQS_SIG_alg_ml_dsa_44), OQS_SIG_free);
        return mldsa.get();
    }
    if (suite == SEGWIT_P2MR_SUITE_SLHDSA) {
        static const Handle slhdsa(OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s), OQS_SIG_free);
        return slhdsa.get();
    }
    return nullptr;
}

bool VerifyOQSWithCtx(unsigned char suite, const std::vector<unsigned char>& pk,
                      const std::vector<unsigned char>& sig, const uint256& msg)
{
    const OQS_SIG* s = SegWitOQSBackend(suite);
    if (!s || !s->sig_with_ctx_support) return false;
    if (pk.size() != s->length_public_key || sig.size() != s->length_signature) return false;
    return OQS_SIG_verify_with_ctx_str(
        s, msg.begin(), 32, sig.data(), sig.size(),
        reinterpret_cast<const uint8_t*>(SEGWIT_P2MR_CONTEXT), std::strlen(SEGWIT_P2MR_CONTEXT),
        pk.data()) == OQS_SUCCESS;
}
#endif

} // namespace

uint256 SegWitP2MRTaggedHash(const std::string& tag, const std::vector<unsigned char>& data)
{
    uint256 tagHash;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(tagHash.begin());
    uint256 out;
    CSHA256 h;
    h.Write(tagHash.begin(), 32).Write(tagHash.begin(), 32);
    if (!data.empty()) h.Write(data.data(), data.size());
    h.Finalize(out.begin());
    return out;
}

uint256 SegWitP2MRKeyCommitment(unsigned char suite, const std::vector<unsigned char>& pk)
{
    std::vector<unsigned char> buf;
    buf.reserve(1 + 5 + pk.size());
    buf.push_back(suite);
    WriteCompactSizeVec(buf, pk.size());
    buf.insert(buf.end(), pk.begin(), pk.end());
    return SegWitP2MRTaggedHash("DogePQ/SegWitKey/v1", buf);
}

uint256 SegWitP2MRLeafHash(unsigned char leaf_version, const std::vector<unsigned char>& leaf_body)
{
    std::vector<unsigned char> buf;
    buf.reserve(1 + 5 + leaf_body.size());
    buf.push_back(leaf_version);
    WriteCompactSizeVec(buf, leaf_body.size());
    buf.insert(buf.end(), leaf_body.begin(), leaf_body.end());
    return SegWitP2MRTaggedHash("TapLeaf", buf);
}

uint256 SegWitP2MRBranchHash(const uint256& a, const uint256& b)
{
    std::vector<unsigned char> buf(64);
    if (std::memcmp(a.begin(), b.begin(), 32) <= 0) {
        std::memcpy(buf.data(), a.begin(), 32);
        std::memcpy(buf.data() + 32, b.begin(), 32);
    } else {
        std::memcpy(buf.data(), b.begin(), 32);
        std::memcpy(buf.data() + 32, a.begin(), 32);
    }
    return SegWitP2MRTaggedHash("TapBranch", buf);
}

bool SegWitP2MRSuiteAvailable(unsigned char suite)
{
    switch (suite) {
    case SEGWIT_P2MR_SUITE_MUSIG:
    case SEGWIT_P2MR_SUITE_SHRINCS:
        return true;
#ifdef ENABLE_LIBOQS
    case SEGWIT_P2MR_SUITE_MLDSA:
    case SEGWIT_P2MR_SUITE_SLHDSA: {
        const OQS_SIG* s = SegWitOQSBackend(suite);
        return s != nullptr && s->sig_with_ctx_support;
    }
#endif
    default:
        return false;
    }
}

bool CheckSegWitP2MRBackends()
{
    if (!SegWitP2MRSuiteAvailable(SEGWIT_P2MR_SUITE_MUSIG) ||
        !SegWitP2MRSuiteAvailable(SEGWIT_P2MR_SUITE_SHRINCS)) {
        return false;
    }

    // Suite 0x01 (BIP 340 Schnorr / MuSig2) self-test using official BIP 340 vector 0
    {
        const std::vector<unsigned char> pk0 = ParseHex("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
        const uint256 msg0 = uint256S("0000000000000000000000000000000000000000000000000000000000000000");
        const std::vector<unsigned char> sig0 = ParseHex(
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0");
        uint256 badMsg0 = msg0;
        badMsg0.begin()[0] ^= 0xff;
        if (!SegWitP2MRVerifySignature(SEGWIT_P2MR_SUITE_MUSIG, pk0, sig0, msg0)) return false;
        if (SegWitP2MRVerifySignature(SEGWIT_P2MR_SUITE_MUSIG, pk0, sig0, badMsg0)) return false;
    }

    // Suite 0x04 (SHRINCS) self-test with pinned SegWit context + indicator sizes
    {
        if (ShrincsSignatureSize(255) != 5777 || ShrincsSignatureSize(254) != 548 || ShrincsSignatureSize(0) != 4619) {
            return false;
        }
        const std::vector<unsigned char> shrPk = ParseHex(
            "7777777777777777777777777777777773f9756092776e601cdc118ddcb73e576930c8de4e6dc1e47dece272aa4f0334");
        const std::vector<unsigned char> shrMsgBytes = ParseHex(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        uint256 shrMsg;
        std::memcpy(shrMsg.begin(), shrMsgBytes.data(), 32);
        const std::vector<unsigned char> shrSig = ParseHex(
            "fedc3f721a51a92025c055470231f9dc6201000750296f76776dcdc9479fff8e"
            "f7ef0d42176e0557e1d35b8fc8ffa947f13ced7d922918ac111464446f9dc1fc"
            "d8be4d09d36de6a0ee7a4e0c448021b0f0ca830b6f4f1af827fc12e88279277f"
            "093e62f0f4bd20cdbcf2f5f99710c1d542ff0125110d0f39e0f8116a97917124"
            "981059d3b22d7f353440622ed75e778f32a6a6cd377dfa7c6f9063bcfbf9beb2"
            "fa774ebd757f419bf90584ab2b92080aefd1b015da7c3c1aa7486e3fd67777a"
            "44f33a6ad47d0cdf94274d8af88db0f31a62944b2fb55fd99276d58bf1175b3a"
            "dac32150965f8c897ffc700318fc033e023904ad3dc20c805c724de9c8a326cb"
            "c97a72e486e74f7dfc0bcacd9a52dd18c5c1aa7b0100d379e394b444e512581e"
            "28e8eb0b373be810bef40c274afcb4dc3ae127380af062735d7fe1250400804f"
            "42f5d9e9a2bf806a823bd9639bb99d51253bfb377ccbaa0ab54352ed57c7049c"
            "4f408c17add25468a1a18e68e9bc9f917162b81310aeb7e579bb26c2ab511838"
            "70b8c04d3dafe87a04e2d657fb342828f89cfbbbbfa8d72e91faaebb0cac1230"
            "ce46a6bb585511e58c260ba2d803368f3da7c8e79cb1c521184f6a712e089d18"
            "5601c0e4ca7507d89539d44e64a2caea1c6c24ce8779d8c3e22cba269bf8fbb1"
            "c1304305ee0f579e9f01052fe2533ce2e5441064383f8b88eaab8991806e1e16"
            "f55654672f13f8ded122ebd1aee46b0502449789519059f65d9f3fd0cb6e24f8"
            "1e68d7b0a");
        uint256 badShrMsg = shrMsg;
        badShrMsg.begin()[0] ^= 0xff;
        if (!SegWitP2MRVerifySignature(SEGWIT_P2MR_SUITE_SHRINCS, shrPk, shrSig, shrMsg)) return false;
        if (SegWitP2MRVerifySignature(SEGWIT_P2MR_SUITE_SHRINCS, shrPk, shrSig, badShrMsg)) return false;
    }

#ifdef ENABLE_LIBOQS
    const OQS_SIG* d = SegWitOQSBackend(SEGWIT_P2MR_SUITE_MLDSA);
    const OQS_SIG* h = SegWitOQSBackend(SEGWIT_P2MR_SUITE_SLHDSA);
    if (!d || !h || !d->sig_with_ctx_support || !h->sig_with_ctx_support) return false;
    if (d->length_public_key != 1312 || d->length_signature != 2420) return false;
    if (h->length_public_key != 32 || h->length_signature != 7856) return false;

    for (unsigned char suite : {SEGWIT_P2MR_SUITE_MLDSA, SEGWIT_P2MR_SUITE_SLHDSA}) {
        const OQS_SIG* s = SegWitOQSBackend(suite);
        std::vector<uint8_t> pk(s->length_public_key), sk(s->length_secret_key), sig(s->length_signature);
        size_t siglen = 0;
        const uint256 msg = uint256S("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        uint256 badMsg = msg;
        badMsg.begin()[0] ^= 0xff;
        if (OQS_SIG_keypair(s, pk.data(), sk.data()) != OQS_SUCCESS) return false;
        if (OQS_SIG_sign_with_ctx_str(
                s, sig.data(), &siglen, msg.begin(), 32,
                reinterpret_cast<const uint8_t*>(SEGWIT_P2MR_CONTEXT), std::strlen(SEGWIT_P2MR_CONTEXT),
                sk.data()) != OQS_SUCCESS) {
            return false;
        }
        sig.resize(siglen);
        if (!SegWitP2MRVerifySignature(suite, pk, sig, msg)) return false;
        if (SegWitP2MRVerifySignature(suite, pk, sig, badMsg)) return false;
        const char* wrongCtx = "dogecoin/wrong-ctx/v1";
        if (OQS_SIG_verify_with_ctx_str(
                s, msg.begin(), 32, sig.data(), sig.size(),
                reinterpret_cast<const uint8_t*>(wrongCtx), std::strlen(wrongCtx),
                pk.data()) == OQS_SUCCESS) {
            return false;
        }
    }
    return true;
#else
    return false;
#endif
}

bool SegWitP2MRVerifySignature(unsigned char suite, const std::vector<unsigned char>& pubkey,
                               const std::vector<unsigned char>& sig, const uint256& msg)
{
    switch (suite) {
    case SEGWIT_P2MR_SUITE_MUSIG:
        return CPubKey::VerifySchnorr(pubkey, msg, sig);
    case SEGWIT_P2MR_SUITE_SHRINCS:
        return VerifyShrincs(pubkey, sig, msg);
#ifdef ENABLE_LIBOQS
    case SEGWIT_P2MR_SUITE_MLDSA:
    case SEGWIT_P2MR_SUITE_SLHDSA:
        return VerifyOQSWithCtx(suite, pubkey, sig, msg);
#endif
    default:
        return false;
    }
}

bool ComputeSegWitP2MRSpendDigest(const CTransaction& tx, unsigned int nIn,
                                  const std::vector<CTxOut>& spentOutputs,
                                  const uint256& genesisHash,
                                  unsigned char hashType,
                                  const std::vector<unsigned char>* annex,
                                  const uint256& leafHash,
                                  const uint256& root,
                                  uint256& spendDigestOut,
                                  const PrecomputedTransactionData* cache)
{
    if (nIn >= tx.vin.size() || spentOutputs.size() != tx.vin.size()) return false;
    const unsigned char baseType = hashType & 0x03;
    const bool anyoneCanPay = (hashType & 0x80) != 0;
    if (baseType == 3 && nIn >= tx.vout.size()) return false;

    std::vector<unsigned char> msg;
    msg.reserve(320);
    msg.push_back(0x00); // epoch
    msg.insert(msg.end(), genesisHash.begin(), genesisHash.end());
    msg.push_back(hashType);
    WriteU32LE(msg, static_cast<uint32_t>(tx.nVersion));
    WriteU32LE(msg, tx.nLockTime);

    if (!anyoneCanPay) {
        uint256 shaPrevouts, shaAmounts, shaScripts, shaSeq;
        if (cache && cache->hasSpentOutputs) {
            shaPrevouts = cache->shaPrevouts;
            shaAmounts = cache->shaAmounts;
            shaScripts = cache->shaScriptPubKeys;
            shaSeq = cache->shaSequences;
        } else {
            CSHA256 hp, ha, hsp, hs;
            for (size_t i = 0; i < tx.vin.size(); ++i) {
                std::vector<unsigned char> tmp;
                CVectorWriter ws(SER_NETWORK, PROTOCOL_VERSION, tmp, 0);
                ws << tx.vin[i].prevout;
                hp.Write(tmp.data(), tmp.size());

                unsigned char amt[8];
                uint64_t val = static_cast<uint64_t>(spentOutputs[i].nValue);
                for (int b = 0; b < 8; ++b) amt[b] = static_cast<unsigned char>((val >> (8 * b)) & 0xff);
                ha.Write(amt, 8);

                std::vector<unsigned char> spk;
                WriteCompactSizeVec(spk, spentOutputs[i].scriptPubKey.size());
                spk.insert(spk.end(), spentOutputs[i].scriptPubKey.begin(), spentOutputs[i].scriptPubKey.end());
                hsp.Write(spk.data(), spk.size());

                unsigned char seq[4];
                for (int b = 0; b < 4; ++b) seq[b] = static_cast<unsigned char>((tx.vin[i].nSequence >> (8 * b)) & 0xff);
                hs.Write(seq, 4);
            }
            hp.Finalize(shaPrevouts.begin());
            ha.Finalize(shaAmounts.begin());
            hsp.Finalize(shaScripts.begin());
            hs.Finalize(shaSeq.begin());
        }
        msg.insert(msg.end(), shaPrevouts.begin(), shaPrevouts.end());
        msg.insert(msg.end(), shaAmounts.begin(), shaAmounts.end());
        msg.insert(msg.end(), shaScripts.begin(), shaScripts.end());
        msg.insert(msg.end(), shaSeq.begin(), shaSeq.end());
    }

    if (baseType != 2 && baseType != 3) {
        uint256 shaOuts;
        if (cache && cache->hasSpentOutputs) {
            shaOuts = cache->shaOutputsSingle;
        } else {
            CSHA256 ho;
            for (const auto& out : tx.vout) {
                std::vector<unsigned char> tmp;
                CVectorWriter ws(SER_NETWORK, PROTOCOL_VERSION, tmp, 0);
                ws << out;
                ho.Write(tmp.data(), tmp.size());
            }
            ho.Finalize(shaOuts.begin());
        }
        msg.insert(msg.end(), shaOuts.begin(), shaOuts.end());
    }

    const unsigned char spendType = static_cast<unsigned char>(0x02 | (annex ? 0x01 : 0x00));
    msg.push_back(spendType);

    if (anyoneCanPay) {
        std::vector<unsigned char> prev;
        CVectorWriter ws(SER_NETWORK, PROTOCOL_VERSION, prev, 0);
        ws << tx.vin[nIn].prevout;
        msg.insert(msg.end(), prev.begin(), prev.end());
        WriteU64LE(msg, static_cast<uint64_t>(spentOutputs[nIn].nValue));
        WriteCompactSizeVec(msg, spentOutputs[nIn].scriptPubKey.size());
        msg.insert(msg.end(), spentOutputs[nIn].scriptPubKey.begin(), spentOutputs[nIn].scriptPubKey.end());
        WriteU32LE(msg, tx.vin[nIn].nSequence);
    } else {
        WriteU32LE(msg, static_cast<uint32_t>(nIn));
    }

    if (annex) {
        std::vector<unsigned char> aVec;
        WriteCompactSizeVec(aVec, annex->size());
        aVec.insert(aVec.end(), annex->begin(), annex->end());
        uint256 annexHash;
        CSHA256().Write(aVec.data(), aVec.size()).Finalize(annexHash.begin());
        msg.insert(msg.end(), annexHash.begin(), annexHash.end());
    }

    if (baseType == 3) {
        std::vector<unsigned char> tmp;
        CVectorWriter ws(SER_NETWORK, PROTOCOL_VERSION, tmp, 0);
        ws << tx.vout[nIn];
        uint256 outHash;
        CSHA256().Write(tmp.data(), tmp.size()).Finalize(outHash.begin());
        msg.insert(msg.end(), outHash.begin(), outHash.end());
    }

    msg.insert(msg.end(), leafHash.begin(), leafHash.end());
    msg.push_back(0x00); // key_version
    WriteU32LE(msg, 0xffffffffU); // codesep_pos
    msg.insert(msg.end(), root.begin(), root.end());

    spendDigestOut = SegWitP2MRTaggedHash("DogePQ/SegWitSpend/v1", msg);
    return true;
}

uint256 ComputeSegWitP2MRSignDigest(unsigned char suite, unsigned char clauseIndex,
                                    const uint256& keyCommitment, const uint256& spendDigest)
{
    std::vector<unsigned char> buf;
    buf.reserve(2 + 32 + 32);
    buf.push_back(suite);
    buf.push_back(clauseIndex);
    buf.insert(buf.end(), keyCommitment.begin(), keyCommitment.end());
    buf.insert(buf.end(), spendDigest.begin(), spendDigest.end());
    return SegWitP2MRTaggedHash("DogePQ/SegWitSign/v1", buf);
}

bool ComputeSegWitP2MRInputCost(const CScriptWitness& witness,
                                 const std::vector<unsigned char>& program32,
                                 int64_t& costOut,
                                 ScriptError* serror)
{
    ParsedSpend spend;
    if (!ParseWitnessSpend(witness, program32, spend, serror)) {
        return false;
    }
    costOut = spend.totalCost;
    return true;
}

bool VerifySegWitP2MRWitness(const CScriptWitness& witness,
                             const std::vector<unsigned char>& program,
                             const BaseSignatureChecker& checker,
                             ScriptError* serror)
{
    ParsedSpend spend;
    if (!ParseWitnessSpend(witness, program, spend, serror)) {
        return false;
    }
    if (spend.isUpgradeHook) {
        if (serror) *serror = SCRIPT_ERR_OK;
        return true;
    }

    if (spend.leaf.flags & SEGWIT_P2MR_FLAG_CLTV) {
        if (!checker.CheckLockTime(CScriptNum(static_cast<int64_t>(spend.leaf.cltv)))) {
            return SetP2MRError(serror, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
        }
    }
    if (spend.leaf.flags & SEGWIT_P2MR_FLAG_CSV) {
        if ((spend.leaf.csv & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_WITNESS);
        }
        if (!checker.CheckSequence(CScriptNum(static_cast<int64_t>(spend.leaf.csv)))) {
            return SetP2MRError(serror, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
        }
    }

    const CTransaction* tx = nullptr;
    unsigned int nIn = 0;
    const std::vector<CTxOut>* spentOutputs = nullptr;
    const PrecomputedTransactionData* cache = nullptr;
    uint256 genesisHash;
    if (!checker.GetSegWitP2MRContext(tx, nIn, spentOutputs, genesisHash, cache) ||
        !tx || !spentOutputs) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_SIG);
    }

    uint256 spendDigest;
    if (!ComputeSegWitP2MRSpendDigest(
            *tx, nIn, *spentOutputs, genesisHash, spend.hashType,
            spend.hasAnnex ? &spend.annex : nullptr,
            spend.leafHash, spend.root, spendDigest, cache)) {
        return SetP2MRError(serror, SCRIPT_ERR_P2MR_SIG);
    }

    for (const auto& signer : spend.signers) {
        if (IsReservedSuite(signer.suite)) continue;
        const uint256 msg = ComputeSegWitP2MRSignDigest(
            signer.suite, signer.clauseIndex, signer.commitment, spendDigest);
        if (!checker.CheckSegWitP2MRSignature(signer.suite, signer.pk, signer.sig, msg)) {
            return SetP2MRError(serror, SCRIPT_ERR_P2MR_SIG);
        }
    }

    if (serror) *serror = SCRIPT_ERR_OK;
    return true;
}

bool IsSegWitP2MRWitnessStandard(const CScriptWitness& witness,
                                  const std::vector<unsigned char>& program32)
{
    ParsedSpend spend;
    ScriptError err;
    if (!ParseWitnessSpend(witness, program32, spend, &err)) return false;
    if (spend.hasAnnex || spend.isUpgradeHook) return false;
    for (const auto& cl : spend.leaf.clauses) {
        if (!IsEnforcedSuite(cl.suite)) return false;
    }
    return true;
}
