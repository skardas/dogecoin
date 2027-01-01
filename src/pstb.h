// SPDX-License-Identifier: MIT
// DIP-PSTB v3 (handover to the migration key). Regtest validation using Core's candidate UTXO view.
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

// The witness is [signature, body, d7] and body = C || P (80 bytes).
constexpr size_t BODY_SIZE = 32 + 48;
inline const unsigned char* BodyKey(const Bytes& body) { return body.data() + 32; }

// A refund never spends a legacy input. The migration key signs it and it
// pays only to that key's own root, after a delay that is fixed
// independently of the sweep height. The actual amount also signs the fee;
// the ordinary value rule keeps the output at most the funding.
inline bool Refund(const CTransaction& tx, const CTxOut& funding, const uint256& genesis,
                   const uint256& key, bool verify)
{
    const auto& in = tx.vin.back();
    const auto& w = in.scriptWitness.stack;
    if (in.nSequence != RefundDelay() || tx.vout.size() != 1 || tx.vout[0].nValue <= 0)
        return false;
    const CScript& pay = tx.vout[0].scriptPubKey;
    if (!IsRoot(pay) || !Match(key, &pay[2])) return false;
    if (!verify) return true;
    Buffer msg;
    msg << genesis << tx.GetHash() << funding;
    return Verify(4, BodyKey(w[1]), 48, w[0].data(), w[0].size(),
                  Hash256(msg, "DogePQ/PSTB/v3/Refund"));
}

// Check the exact two direct pushes and ALL|ANYONECANPAY (0x81): the
// signature covers its own input and the one output, which pays to the
// migration key. It is made before the commitment exists. Ordinary Core
// script validation still verifies the signature and the P2PKH key hash.
inline bool LegacyKey(const CScript& s)
{
    if (s.empty()) return false;
    const size_t n = s[0];
    if (n < 9 || n > 73 || s.size() < n + 2 || s[n] != 0x81) return false;
    const size_t len = s[n+1];
    if ((len != 33 && len != 65) || s.size() != n + 2 + len) return false;
    // Enforce BIP66 even below the ordinary DER height.
    return CheckSignatureEncoding(Bytes(s.begin()+1, s.begin()+1+n), SCRIPT_VERIFY_DERSIG, nullptr);
}

inline bool Sweep(const CTransaction& tx, const CCoinsViewCache& view, int64_t anchorHeight,
                  const CTxOut& funding, const uint256& key, const uint256& genesis,
                  int64_t& cost, bool verify)
{
    const size_t n = tx.vin.size() - 1;
    const auto& anchor = tx.vin.back();
    const auto& w = anchor.scriptWitness.stack;
    const int64_t mandatory = PSTBHeight();
    // v3: the legacy keys hand the coins to the migration key. The sweep
    // has exactly one output and it pays to that key's own root.
    if (anchor.nSequence != uint32_t(DipDelay()) || tx.vout.size() != 1 ||
        int64_t(tx.nLockTime) != mandatory - 1)
        return false;
    const CTxOut& pay = tx.vout[0];
    if (pay.nValue <= 0 || !IsRoot(pay.scriptPubKey) || !Match(key, &pay.scriptPubKey[2])) return false;

    // Bound the legacy hashing work: one 0x81 preimage holds one input and
    // the one 43-byte output (123 bytes), so each legacy input costs 1.
    if (n > size_t(MAX_TX_COST) || !Charge(cost, int64_t(n), MAX_TX_COST)) return false;

    // Serialize spent outputs in input order during the same UTXO walk.
    // The budget pass does not build a release message.
    Buffer release;
    if (verify) {
        release << genesis << tx.GetHash();
        WriteCompactSize(release, tx.vin.size());
    }
    for (size_t i = 0; i < n; ++i) {
        const CTxIn& in = tx.vin[i];
        const auto* coins = view.AccessCoins(in.prevout.hash);
        if (!coins || !coins->IsAvailable(in.prevout.n) || !coins->nHeight || coins->nHeight >= anchorHeight) return false;
        const auto& coin = coins->vout[in.prevout.n];
        if (!Legacy(coin.scriptPubKey) || !in.scriptWitness.IsNull() ||
            in.nSequence != 0xfffffffeU ||
            !LegacyKey(in.scriptSig)) return false;
        if (verify) release << coin;
    }
    if (!verify) return true;

    // C commits to the signed template: the sweep without its last input.
    // So the commitment proves that its maker held every legacy key.
    CMutableTransaction base(tx);
    base.vin.pop_back();
    Buffer record;
    record << genesis << base.GetHash();
    if (!Match(Hash256(record, "DogePQ/PSTB/v3/Record"), w[1].data())) return false;

    // The funding coin holds 52 20 root, so D needs no separate root.
    release << funding;
    return Verify(4, BodyKey(w[1]), 48, w[0].data(), w[0].size(),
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
    if (!in.scriptSig.empty() || w.size() != 3 || w[1].size() != BODY_SIZE ||
        w[2].size() != 1 || w[2][0] != CONTROL) return false;
    int64_t cost = Shrincs(w[0].data(), w[0].size());
    if (!cost) return false;
    const auto* coins = view.AccessCoins(in.prevout.hash);
    if (!coins || coins->nHeight < PSTBCommitHeight() ||
        int64_t(height) - coins->nHeight < (refund ? RefundDelay() : uint32_t(DipDelay()))) return false;
    if (!coins->IsAvailable(in.prevout.n)) return false;
    const auto& funding = coins->vout[in.prevout.n];
    // The body holds the migration key P; its policy B root R is the payee.
    const uint256 key = PolicyB(Bytes(BodyKey(w[1]), BodyKey(w[1]) + 48));
    const uint256 root = Leaf(0xd6, w[1]);
    if (funding.nValue <= 0 || !IsRoot(funding.scriptPubKey) || !Match(root, &funding.scriptPubKey[2]))
        return false;
    const auto& genesis = Params().GetConsensus(0).hashGenesisBlock;
    if (refund) {
        if (!Refund(tx, funding, genesis, key, verify)) return false;
    } else if (!Sweep(tx, view, coins->nHeight, funding, key, genesis, cost, verify)) return false;
    return Charge(budget, cost, MAX_BLOCK_COST);
}
} // namespace pstb
} // namespace dip
#endif
