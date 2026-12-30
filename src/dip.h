// Experimental regtest-only P2MR transaction validation. MIT license.
// Included by validation.cpp. No persistent state or key material.
#ifndef DOGECOIN_DIP_H
#define DOGECOIN_DIP_H

#include "crypto/sha256.h"
#include "crypto/common.h"
#include "dipflags.h"
#include "streams.h"

namespace dip {
using Bytes = std::vector<unsigned char>;
constexpr int64_t MAX_INPUT_COST = 16000;
constexpr int64_t MAX_TX_COST = 40000;
constexpr int64_t MAX_BLOCK_COST = 400000;

inline bool Charge(int64_t& total, int64_t cost, int64_t limit)
{
    if (cost < 0 || cost > limit || total < 0 || total > limit - cost) return false;
    total += cost;
    return true;
}
struct Buffer : CDataStream {
    Buffer() : CDataStream(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) {}
    void Raw(const Bytes& v) { if (!v.empty()) write((const char*)v.data(), v.size()); }
};
inline uint256 Hash256(const Buffer& v, const char* tag = nullptr)
{
    CSHA256 h;
    uint256 result;
    if (tag) {
        CSHA256().Write((const unsigned char*)tag, strlen(tag)).Finalize(result.begin());
        h.Write(result.begin(), 32).Write(result.begin(), 32);
    }
    if (!v.empty()) h.Write((const unsigned char*)&v[0], v.size());
    h.Finalize(result.begin());
    return result;
}
inline uint256 Leaf(unsigned char version, const Bytes& body)
{
    Buffer b;
    b << version << body;
    return Hash256(b, "TapLeaf");
}
inline uint256 Key(unsigned char suite, const Bytes& pub)
{
    Buffer b;
    b << suite << pub;
    return Hash256(b, "DogePQ/SegWitKey/v1");
}
inline bool Legacy(const CScript& s)
{
    return s.size() == 25 && s[0] == OP_DUP && s[1] == OP_HASH160 && s[2] == 20 &&
        s[23] == OP_EQUALVERIFY && s[24] == OP_CHECKSIG;
}
inline bool IsRoot(const CScript& s)
{
    return s.size() == 34 && s[0] == OP_2 && s[1] == 32;
}
inline bool Match(const uint256& h, const unsigned char* p)
{
    return std::equal(h.begin(), h.end(), p);
}
inline int Shrincs(const unsigned char* sig, size_t size)
{
    if (!size) return 0;
    if (*sig == 255) return size == 5777 ? 750 : 0;
    const size_t depth = 255 - *sig;
    return size == 531 + std::min<size_t>(8, (depth+7)/8) + 16*depth ? 200 : 0;
}
#ifdef ENABLE_DIP_REGTEST
extern "C" int DipVerify(int, const void*, int, const void*, int, const void*);
#endif
inline bool Verify(int suite, const unsigned char* pk, int n, const unsigned char* sig, int m, const uint256& hash)
{
#ifdef ENABLE_DIP_REGTEST
    return DipVerify(suite, pk, n, sig, m, hash.begin()) == 1;
#else
    return false;
#endif
}

} // namespace dip
#include "pstb.h"
namespace dip {

struct Digests {
    uint256 inputs, amounts, scripts, sequences, outputs;
    bool ready = false;
    uint256 Spend(const CTransaction& tx, const CCoinsViewCache& view, unsigned i, const uint256& root, const Bytes* annex)
    {
        if (!ready) {
            Buffer a,b,c,d,e;
            for (const auto& in : tx.vin) {
                const auto& prev = view.GetOutputFor(in);
                a << in.prevout;
                b << prev.nValue;
                c << static_cast<const CScriptBase&>(prev.scriptPubKey);
                d << in.nSequence;
            }
            for (const auto& out : tx.vout) e << out;
            inputs = Hash256(a);
            amounts = Hash256(b);
            scripts = Hash256(c);
            sequences = Hash256(d);
            outputs = Hash256(e);
            ready = true;
        }
        Buffer msg;
        msg << uint8_t(0) << Params().GetConsensus(0).hashGenesisBlock << uint8_t(0)
            << tx.nVersion << tx.nLockTime << inputs << amounts << scripts << sequences << outputs
            << uint8_t(annex ? 3 : 2) << uint32_t(i);
        if (annex) {
            Buffer a;
            a << *annex;
            msg << Hash256(a);
        }
        msg << root << uint8_t(0) << uint32_t(-1) << root;
        return Hash256(msg, "DogePQ/SegWitSpend/v1");
    }
};

inline bool Native(const CTransaction& tx, const CCoinsViewCache& view, unsigned i,
                   Digests& hashes, int64_t& cost, bool verify, bool relay)
{
    const auto& in = tx.vin[i];
    const auto& w = in.scriptWitness.stack;
    if (!in.scriptSig.empty() || w.size() < 2) return false;
    for (const auto& item : w) if (item.size() > 8192) return false;
    const Bytes* annex = w.size() >= 3 && !w.back().empty() && w.back()[0] == 0x50 ? &w.back() : nullptr;
    if (annex && relay) return false;
    const size_t count = w.size() - (annex ? 1 : 0);
    const auto& ctrl = w[count-1];
    const auto& body = w[count-2];
    if (ctrl.size() != 1 || !(ctrl[0]&1) || ctrl[0] < 0xd3) return false;
    const uint256 root = Leaf(ctrl[0]&0xfe, body);
    if (!Match(root, &view.GetOutputFor(in).scriptPubKey[2])) return false;
    if (ctrl[0] != 0xd3) return !relay;
    if (body.size() < 2 || body[0] || !w[0].empty()) return false;
    unsigned clauses = body[1];
    if ((clauses != 1 && clauses != 2) || count != 3+clauses || body.size() != 2+35*clauses) return false;
    if (clauses == 2 && (body[2] != 4 || body[37] != 6)) return false;
    int64_t inputCost = 0;
    for (unsigned j=0; j<clauses; ++j) {
        const auto* clause = &body[2+35*j];
        const auto& item = w[j+1];
        const unsigned suite = clause[0];
        if (clause[1] != 1 || clause[2] != 1 || suite < 4 || suite > 6) return false;
        const size_t n = suite == 4 ? 48 : suite == 5 ? 67 : 1793;
        if (item.size() <= n+1 || item[0]) return false;
        const unsigned char* pk = item.data()+1;
        const auto* sig = pk+n;
        size_t m = item.size()-1-n;
        int charge = suite == 4 ? Shrincs(sig,m) : suite == 5 ? (m == 132 ? 2650 : 0) : (m == 1280 ? 350 : 0);
        if (!charge) return false;
        if (!Charge(inputCost, charge, MAX_INPUT_COST) || !Charge(cost, charge, MAX_TX_COST)) return false;
        uint256 key = Key(suite, Bytes(pk,pk+n));
        if (!Match(key,clause+3)) return false;
        if (verify) {
            Buffer data;
            data << uint8_t(suite) << uint8_t(j) << key << hashes.Spend(tx,view,i,root,annex);
            if (!Verify(suite,pk,n,sig,m,Hash256(data,"DogePQ/SegWitSign/v1"))) return false;
        }
    }
    return true;
}

inline bool Check(const CTransaction& tx, const CCoinsViewCache& view, int height,
                  int64_t& budget, bool verify, bool relay)
{
    const PSTBPhase phase = PSTBPhaseAt(height);
    if (phase == PSTBPhase::MANDATORY) {
        for (const auto& out : tx.vout)
            if (Legacy(out.scriptPubKey)) return false;
    }
    if (tx.IsCoinBase()) return true;
    if (phase != PSTBPhase::INACTIVE) {
        for (const auto& in : tx.vin) {
            const auto& script = view.GetOutputFor(in).scriptPubKey;
            if ((phase == PSTBPhase::MANDATORY && Legacy(script)) ||
                (IsRoot(script) && pstb::IsCommitmentSpend(in)))
                return pstb::Check(tx, view, height, phase, budget, verify);
        }
    }
    int64_t cost = 0;
    Digests hashes;
    bool allLegacy = true, reserved = false;
    for (unsigned i=0; i<tx.vin.size(); ++i) {
        const auto& in = tx.vin[i];
        const auto& script = view.GetOutputFor(in).scriptPubKey;
        const auto& w = in.scriptWitness.stack;
        if (Legacy(script)) {
            if (w.empty()) continue;
            if (relay || i || w.size() != 1 || w[0].size() < 4 || w[0].size() > 8192 ||
                memcmp(w[0].data(),"PMKB",4)) return false;
            reserved = true;
        } else {
            allLegacy = false;
            if (IsRoot(script)) {
                if (!Native(tx,view,i,hashes,cost,verify,relay)) return false;
            }
        }
    }
    if (reserved && !allLegacy) return false;
    return Charge(budget, cost, MAX_BLOCK_COST);
}
} // namespace dip
#endif
