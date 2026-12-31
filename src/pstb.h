// SPDX-License-Identifier: MIT
// DIP-PSTB v3 (late recipient). Regtest validation using Core's candidate UTXO view.
// Included after the common P2MR helpers in dip.h.
#ifndef DOGECOIN_PSTB_H
#define DOGECOIN_PSTB_H

namespace dip {
namespace pstb {
constexpr unsigned char CONTROL = 0xd7;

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
    if (tx.nLockTime || in.nSequence != RefundDelay() || w[2].size() != 72 ||
        tx.vout.size() != 1 || tx.vout[0].nValue <= 0 || tx.vout[0].nValue > funding.nValue)
        return false;
    const CScript& pay = tx.vout[0].scriptPubKey;
    const uint256 root = PolicyB(w[0]);
    if (!IsRoot(pay) || !Match(root, &pay[2]) || !Match(root, &w[2][40])) return false;
    if (!verify) return true;
    Buffer msg;
    msg << genesis << tx.GetHash() << funding;
    return Verify(4, w[0].data(), w[0].size(), w[1].data(), w[1].size(),
                  Hash256(msg, "DogePQ/PSTB/v3/Refund"));
}

// Check the exact two direct pushes and SINGLE|ANYONECANPAY. Ordinary Core
// script validation still verifies the signature and the P2PKH key hash.
inline bool LegacyKey(const CScript& s, Bytes& pk)
{
    if (s.empty()) return false;
    const size_t n = s[0];
    if (n < 9 || n > 73 || s.size() < n + 2 || s[n] != 0x83) return false;
    const size_t len = s[n+1];
    if ((len != 33 && len != 65) || s.size() != n + 2 + len) return false;
    // Enforce BIP66 even below the ordinary DER height.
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
    const int64_t mandatory = PSTBHeight();
    // Outputs 0..n-1 are the authorization outputs, each signed by the
    // legacy input with the same index (SIGHASH_SINGLE). Payments follow.
    if (anchor.nSequence != uint32_t(DipDelay()) || tx.vout.size() < n + 1 ||
        int64_t(tx.nLockTime) != mandatory - 1)
        return false;
    const auto& auth = tx.vout[0];
    if (auth.nValue != 0 || auth.scriptPubKey.size() != 34 ||
        auth.scriptPubKey[0] != OP_RETURN || auth.scriptPubKey[1] != 32) return false;
    for (size_t i = 1; i < n; ++i)
        if (tx.vout[i] != auth) return false;
    for (size_t i = n; i < tx.vout.size(); ++i) {
        const auto& s = tx.vout[i].scriptPubKey;
        if (!s.empty() && s[0] == OP_RETURN) return false;
    }

    // Bound the legacy hashing work: one 0x83 preimage holds one input,
    // up to n-1 blanked outputs and one authorization output.
    const int64_t bytes = 4 + 1 + 41 + 25 + GetSizeOfCompactSize(n) + 9 * (int64_t(n) - 1) + 43 + 4 + 4;
    const int64_t chunks = (bytes + 511) / 512;
    if (chunks <= 0 || n > size_t(MAX_TX_COST / chunks) ||
        !Charge(cost, int64_t(n) * chunks, MAX_TX_COST)) return false;

    Buffer manifest;
    manifest << genesis << PolicyB(w[0]) << funding.nValue << uint32_t(DipDelay());
    WriteCompactSize(manifest, n);
    for (size_t i = 0; i < n; ++i) {
        const CTxIn& in = tx.vin[i];
        const auto& coin = view.GetOutputFor(in);
        const auto* coins = view.AccessCoins(in.prevout.hash);
        Bytes pk;
        if (!coins || !coins->nHeight || coins->nHeight >= anchorHeight ||
            !Legacy(coin.scriptPubKey) || !in.scriptWitness.IsNull() ||
            in.nSequence != 0xfffffffeU ||
            !LegacyKey(in.scriptSig, pk)) return false;
        manifest << in.prevout << uint32_t(coins->nHeight) << coin << pk;
    }
    if (!verify) return true;

    uint256 m = Hash256(manifest, "DogePQ/PSTB/v3/Authorization");
    if (w[2].size() == 72) {
        Buffer plan;
        plan << m;
        plan.write(reinterpret_cast<const char*>(&w[2][40]), 32);
        m = Hash256(plan, "DogePQ/PSTB/v3/RefundPlan");
    }
    if (!Match(m, &auth.scriptPubKey[2])) return false;
    // T0: the legacy inputs and only the authorization outputs.
    CMutableTransaction base(tx);
    base.vin.pop_back();
    base.vout.resize(n);
    Buffer record;
    record << m << base.GetHash();
    if (!Match(Hash256(record, "DogePQ/PSTB/v3/Record"), &w[2][8])) return false;

    Buffer release;
    release << genesis << tx.GetHash();
    WriteCompactSize(release, tx.vin.size());
    for (const auto& in : tx.vin) release << view.GetOutputFor(in);
    release << root;
    return Verify(4, w[0].data(), w[0].size(), w[1].data(), w[1].size(),
                  Hash256(release, "DogePQ/PSTB/v3/Release"));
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
        memcmp(w[2].data(), "PSTB", 4) || ReadLE32(&w[2][4]) != uint32_t(DipDelay())) return false;
    int64_t cost = Shrincs(w[1].data(), w[1].size());
    if (!cost || cost > MAX_INPUT_COST) return false;
    const auto* coins = view.AccessCoins(in.prevout.hash);
    if (!coins || coins->nHeight < PSTBCommitHeight() ||
        int64_t(height) - coins->nHeight < (refund ? RefundDelay() : uint32_t(DipDelay()))) return false;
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
