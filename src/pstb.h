// SPDX-License-Identifier: MIT
// DIP-PSTB v2. Regtest validation using Core's candidate UTXO view.
// Included after the common P2MR helpers in dip.h.
#ifndef DOGECOIN_PSTB_H
#define DOGECOIN_PSTB_H

namespace dip {
namespace pstb {
constexpr unsigned char CONTROL = 0xd7;
constexpr uint32_t REFUND_DELAY = 30 * PSTB_DELAY;

inline bool IsCommitmentSpend(const CTxIn& in)
{
    const auto& w = in.scriptWitness.stack;
    size_t n = w.size();
    if (n >= 3 && !w.back().empty() && w.back()[0] == 0x50) --n;
    // Detect even an annexed d6. Both valid paths require the exact frame.
    return n >= 2 && w[n-1].size() == 1 && w[n-1][0] == CONTROL;
}

inline uint256 PolicyB(const Bytes& pk)
{
    const uint256 k = Key(4, pk);
    Bytes b{0, 1, 4, 1, 1};
    b.insert(b.end(), k.begin(), k.end());
    return Leaf(0xd2, b);
}

// A refund never spends a legacy input. Its destination and delay are fixed
// independently of the sweep height. The actual amount also signs the fee.
inline bool Refund(const CTransaction& tx, const CTxOut& funding, const uint256& genesis,
                   bool verify)
{
    const auto& in = tx.vin.back();
    const auto& w = in.scriptWitness.stack;
    if (tx.nLockTime || in.nSequence != REFUND_DELAY || w[2].size() != 72 ||
        tx.vout.size() != 1 || tx.vout[0].nValue <= 0 || tx.vout[0].nValue > funding.nValue)
        return false;
    const CScript& pay = tx.vout[0].scriptPubKey;
    const uint256 root = PolicyB(w[0]);
    if (!IsRoot(pay) || !Match(root, &pay[2]) || !Match(root, &w[2][40])) return false;
    if (!verify) return true;
    Buffer msg;
    msg << genesis << tx.GetHash() << funding;
    return Verify(4, w[0].data(), w[0].size(), w[1].data(), w[1].size(),
                  Hash256(msg, "DogePQ/PSTB/v2/Refund"));
}

// Check the exact two direct pushes and ALL|ANYONECANPAY. Ordinary Core
// script validation still verifies the signature and the P2PKH key hash.
inline bool LegacyKey(const CScript& s, Bytes& pk)
{
    if (s.empty()) return false;
    const size_t n = s[0];
    if (n < 9 || n > 73 || s.size() < n + 2 || s[n] != 0x81) return false;
    const size_t len = s[n+1];
    if ((len != 33 && len != 65) || s.size() != n + 2 + len) return false;
    // Enforce BIP66 on both template forms even below the ordinary DER height.
    if (!CheckSignatureEncoding(Bytes(s.begin()+1, s.begin()+1+n), SCRIPT_VERIFY_DERSIG, nullptr))
        return false;
    pk.assign(s.begin()+2+n, s.end());
    return true;
}

inline bool Sweep(const CTransaction& tx, const CCoinsViewCache& view, int64_t anchorHeight,
                  const uint256& root, const uint256& genesis, int64_t& cost, bool verify)
{
    const size_t n = tx.vin.size() - 1;
    const auto& anchor = tx.vin.back();
    const auto& w = anchor.scriptWitness.stack;
    const auto& funding = view.GetOutputFor(anchor);
    const int64_t mandatory = GetArg("-pstbheight", 0);
    if (anchor.nSequence != PSTB_DELAY || tx.vout.size() < 2 ||
        (tx.nLockTime == 0 ? anchorHeight < mandatory : int64_t(tx.nLockTime) != mandatory - 1))
        return false;
    const auto& auth = tx.vout.back();
    if (auth.nValue != 0 || auth.scriptPubKey.size() != 34 ||
        auth.scriptPubKey[0] != OP_RETURN || auth.scriptPubKey[1] != 32) return false;
    for (size_t i = 0; i + 1 < tx.vout.size(); ++i) {
        const auto& s = tx.vout[i].scriptPubKey;
        if (!s.empty() && s[0] == OP_RETURN) return false;
    }

    // Bound work before serializing the manifest. Both vectors have already
    // passed the stripped transaction size limit.
    const int64_t bytes = 8 + GetSizeOfCompactSize(n+1) + 41 * int64_t(n+1) + 25 + 4
        + ::GetSerializeSize(tx.vout, SER_NETWORK, PROTOCOL_VERSION);
    const int64_t chunks = (bytes + 511) / 512;
    if (chunks <= 0 || n > size_t(MAX_TX_COST / chunks) ||
        !Charge(cost, int64_t(n) * chunks, MAX_TX_COST)) return false;

    Buffer manifest;
    manifest << genesis << PolicyB(w[0]) << funding.nValue << uint32_t(PSTB_DELAY);
    WriteCompactSize(manifest, n);
    for (size_t i = 0; i < n; ++i) {
        const CTxIn& in = tx.vin[i];
        const auto& coin = view.GetOutputFor(in);
        const auto* coins = view.AccessCoins(in.prevout.hash);
        Bytes pk;
        if (!coins || !coins->nHeight || coins->nHeight >= anchorHeight ||
            !Legacy(coin.scriptPubKey) || !in.scriptWitness.IsNull() ||
            in.nSequence != (tx.nLockTime ? 0xfffffffeU : 0xffffffffU) ||
            !LegacyKey(in.scriptSig, pk)) return false;
        manifest << in.prevout << uint32_t(coins->nHeight) << coin << pk;
    }
    if (!verify) return true;

    uint256 m = Hash256(manifest, "DogePQ/PSTB/v2/Authorization");
    if (w[2].size() == 72) {
        Buffer plan;
        plan << m;
        plan.write(reinterpret_cast<const char*>(&w[2][40]), 32);
        m = Hash256(plan, "DogePQ/PSTB/v2/RefundPlan");
    }
    if (!Match(m, &auth.scriptPubKey[2])) return false;
    CMutableTransaction base(tx);
    base.vin.pop_back();
    Buffer record;
    record << m << base.GetHash();
    if (!Match(Hash256(record, "DogePQ/PSTB/v2/Record"), &w[2][8])) return false;

    Buffer release;
    release << genesis << tx.GetHash();
    WriteCompactSize(release, tx.vin.size());
    for (const auto& in : tx.vin) release << view.GetOutputFor(in);
    release << root;
    return Verify(4, w[0].data(), w[0].size(), w[1].data(), w[1].size(),
                  Hash256(release, "DogePQ/PSTB/v2/Release"));
}

// Called for every mandatory legacy spend and every protected d6 spend.
// This path consumes the whole transaction and charges its budget once.
inline bool Check(const CTransaction& tx, const CCoinsViewCache& view, int height,
                  PSTBPhase phase, int64_t& budget, bool verify)
{
    const bool refund = tx.vin.size() == 1;
    if ((!refund && phase != PSTBPhase::MANDATORY) || tx.nVersion != 2) return false;
    const auto& in = tx.vin.back();
    const auto& w = in.scriptWitness.stack;
    if (!in.scriptSig.empty() || w.size() != 4 || w[0].size() != 48 ||
        (w[2].size() != 40 && w[2].size() != 72) || w[3].size() != 1 || w[3][0] != CONTROL ||
        memcmp(w[2].data(), "PSTB", 4) || ReadLE32(&w[2][4]) != PSTB_DELAY) return false;
    int64_t cost = Shrincs(w[1].data(), w[1].size());
    if (!cost || cost > MAX_INPUT_COST) return false;
    const auto* coins = view.AccessCoins(in.prevout.hash);
    if (!coins || coins->nHeight < GetArg("-pstbcommitheight", 0) ||
        int64_t(height) - coins->nHeight < (refund ? REFUND_DELAY : PSTB_DELAY)) return false;
    const auto& funding = view.GetOutputFor(in);
    const uint256 root = Leaf(0xd6, w[2]);
    if (funding.nValue <= 0 || !IsRoot(funding.scriptPubKey) || !Match(root, &funding.scriptPubKey[2]))
        return false;
    const auto& genesis = Params().GetConsensus(0).hashGenesisBlock;
    if (refund) {
        if (!Refund(tx, funding, genesis, verify)) return false;
    } else if (!Sweep(tx, view, coins->nHeight, root, genesis, cost, verify)) return false;
    return Charge(budget, cost, MAX_BLOCK_COST);
}
} // namespace pstb
} // namespace dip
#endif
