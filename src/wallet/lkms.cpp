// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#include "wallet/lkms.h"

#include "crypto/sha256.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace lkms {

bool TxidLess(const uint256& a, const uint256& b)
{
    // Display hex order: compare from the last byte.
    for (int i = 31; i >= 0; --i)
        if (a.begin()[i] != b.begin()[i]) return a.begin()[i] < b.begin()[i];
    return false;
}

namespace {
bool OutpointLess(const COutPoint& a, const COutPoint& b)
{
    if (a.hash != b.hash) return TxidLess(a.hash, b.hash);
    return a.n < b.n;
}

bool NoSigner(const Coin& c) { return c.watchOnly && c.signer == Signer::NONE; }

struct OutpointHash {
    size_t operator()(const COutPoint& o) const { return o.hash.GetCheapHash() ^ ((uint64_t)o.n * 0x9e3779b97f4a7c15ULL); }
};
template <typename V>
using OutpointMap = std::unordered_map<COutPoint, V, OutpointHash>;
using OutpointSet = std::unordered_set<COutPoint, OutpointHash>;

std::set<std::string> Targets(const Input& in);

// Everything EvaluateKey needs that does not depend on the key, built once
// per report: hash lookups, coins grouped by key (no keys x coins scans).
struct Context {
    int next = 0;
    OutpointMap<std::vector<size_t> > covering; // outpoint -> indexes of active plans
    std::vector<bool> planInTarget;             // by plan index
    OutpointMap<std::string> excluded;
    std::unordered_map<std::string, std::vector<const Coin*> > coinsByKey;

    explicit Context(const Input& in)
    {
        next = in.chain.tip + 1;
        const std::set<std::string> targets = Targets(in);
        planInTarget.resize(in.plans.size());
        size_t total = 0;
        for (const Plan& p : in.plans) total += p.active ? p.inputs.size() : 0;
        covering.reserve(total);
        for (size_t i = 0; i < in.plans.size(); ++i) {
            const Plan& p = in.plans[i];
            planInTarget[i] = targets.count(p.id) > 0;
            if (!p.active) continue;
            for (const COutPoint& o : p.inputs) {
                std::vector<size_t>& v = covering[o];
                if (v.empty() || v.back() != i) v.push_back(i);
            }
        }
        for (const Exclusion& x : in.exclusions) excluded[x.outpoint] = x.reason;
        for (const Coin& c : in.coins) coinsByKey[c.key].push_back(&c);
    }
};

KeyReport EvaluateKeyIn(const Input& in, const Context& ctx, const Key& key);

std::set<std::string> Targets(const Input& in)
{
    std::set<std::string> t;
    if (in.group.present) {
        for (const Batch& b : in.group.batches) t.insert(b.planId);
    } else if (in.hasTargets) {
        t.insert(in.targets.begin(), in.targets.end());
    } else {
        for (const Plan& p : in.plans)
            if (p.active) t.insert(p.id);
    }
    return t;
}

std::string Combine(const std::set<std::string>& values, const std::vector<std::string>& order)
{
    for (const std::string& v : order)
        if (values.count(v)) return v;
    return order.back();
}

bool ConfirmedFunding(const Chain& chain, const Funding& f)
{
    return f.state == FundingState::UNSPENT && f.height > 0 && f.height >= chain.commitHeight;
}

bool Older(const std::vector<Coin>& inputs, const Funding& f)
{
    for (const Coin& c : inputs)
        if (!(c.height > 0 && c.height < f.height)) return false;
    return true;
}

bool FundingLess(const Funding& a, const Funding& b)
{
    if (a.height != b.height) return a.height < b.height;
    return OutpointLess(a.outpoint, b.outpoint);
}

bool MatureAt(const Chain& chain, int height)
{
    return chain.tip + 1 >= std::max(chain.activationHeight, height + chain.delay);
}
} // namespace

bool CoinLess(const Coin& a, const Coin& b)
{
    if (a.height != b.height) return a.height < b.height;
    return OutpointLess(a.outpoint, b.outpoint);
}

bool IsImmature(const Coin& c, int nextHeight, int maturity)
{
    return c.coinbase && c.height > 0 && nextHeight - c.height < maturity;
}

std::string OutpointText(const COutPoint& p) { return p.hash.GetHex() + ":" + std::to_string(p.n); }

KeyReport EvaluateKey(const Input& in, const Key& key)
{
    const Context ctx(in);
    return EvaluateKeyIn(in, ctx, key);
}

namespace {
KeyReport EvaluateKeyIn(const Input& in, const Context& ctx, const Key& key)
{
    const int next = ctx.next;
    const auto& covering = ctx.covering;
    const auto& excluded = ctx.excluded;

    KeyReport r;
    r.keyId = key.ref;
    r.addresses = key.addresses;
    std::vector<const Coin*> coins;
    const auto mine = ctx.coinsByKey.find(key.ref);
    if (mine != ctx.coinsByKey.end()) coins = mine->second;
    std::sort(coins.begin(), coins.end(), [](const Coin* a, const Coin* b) { return CoinLess(*a, *b); });
    for (const Coin* pc : coins) {
        const Coin& c = *pc;
        if (c.conflicted) {
            r.conflicted.push_back(c.outpoint);
            continue;
        }
        const auto cov = covering.find(c.outpoint);
        if (c.pending == Pending::SPEND && cov == covering.end()) {
            r.pending.push_back({c.outpoint, "spend"});
            continue;
        }
        if (c.pending != Pending::NONE) r.pending.push_back({c.outpoint, c.pending == Pending::SPEND ? "spend" : "receive"});
        ++r.totalUtxos;
        r.totalAmount += c.value;
        if (IsImmature(c, next, in.chain.coinbaseMaturity)) r.immatureCoinbase.push_back(c.outpoint);
        if (c.userLocked) r.lockedByUser.push_back(c.outpoint);
        if (NoSigner(c)) r.watchOnly.push_back(c.outpoint);
        if (cov != covering.end()) {
            ++r.coveredUtxos;
            r.coveredAmount += c.value;
            bool inTarget = false;
            for (size_t i : cov->second) inTarget = inTarget || ctx.planInTarget[i];
            if (!inTarget) ++r.coveredByOtherPlans;
            continue;
        }
        Uncovered u;
        u.outpoint = c.outpoint;
        u.amount = c.value;
        const auto ex = excluded.find(c.outpoint);
        if (ex != excluded.end()) {
            u.reason = "excluded";
            u.note = ex->second;
        } else if (c.height == 0) {
            u.reason = "unconfirmed";
        } else if (c.userLocked) {
            u.reason = "locked_by_user";
        } else if (NoSigner(c)) {
            u.reason = "watch_only";
        } else {
            u.reason = "not_in_plan";
        }
        r.uncovered.push_back(u);
    }
    if (!in.facts.synced) r.unknownReasons.push_back("not_synced");
    if (!in.facts.scanComplete) r.unknownReasons.push_back("scan_incomplete");
    if (in.facts.prunedHistory) r.unknownReasons.push_back("pruned_history");
    if (!key.pubkeyKnown) r.unknownReasons.push_back("pubkey_unknown");
    r.scanComplete = r.unknownReasons.empty();
    r.coverage = !r.unknownReasons.empty() ? "unknown" : !r.uncovered.empty() ? "incomplete" : "complete";
    if (!key.evidence.empty()) {
        r.exposure = "known_exposed";
        r.hasFirstExposed = true;
        r.firstExposed = key.evidence.front().txid;
    } else if (!key.historyComplete || !key.pubkeyKnown || !in.facts.synced || !in.facts.scanComplete ||
               in.facts.prunedHistory) {
        r.exposure = "unknown";
    } else {
        r.exposure = "no_known_exposure";
    }
    return r;
}
} // namespace

std::vector<Coin> Eligible(const Input& in)
{
    OutpointSet covered, excluded;
    for (const Plan& p : in.plans)
        if (p.active) covered.insert(p.inputs.begin(), p.inputs.end());
    for (const Exclusion& x : in.exclusions) excluded.insert(x.outpoint);
    std::unordered_set<std::string> refs;
    for (const Key& k : in.keys)
        if (k.pubkeyKnown) refs.insert(k.ref);
    std::vector<Coin> out;
    for (const Coin& c : in.coins) {
        if (!refs.count(c.key)) continue;
        if (c.conflicted || c.pending != Pending::NONE || c.height == 0 || covered.count(c.outpoint) ||
            excluded.count(c.outpoint) || c.userLocked || NoSigner(c))
            continue;
        out.push_back(c);
    }
    std::sort(out.begin(), out.end(), CoinLess);
    return out;
}

bool ChooseFunding(const Chain& chain, const std::vector<Funding>& fundings, const std::vector<Coin>& inputs,
                   Funding& out)
{
    std::vector<Funding> usable;
    for (const Funding& f : fundings)
        if (ConfirmedFunding(chain, f) && Older(inputs, f)) usable.push_back(f);
    std::sort(usable.begin(), usable.end(), FundingLess);
    for (const Funding& f : usable)
        if (f.chosen) {
            out = f;
            return true;
        }
    for (const Funding& f : usable)
        if (MatureAt(chain, f.height)) {
            out = f;
            return true;
        }
    if (usable.empty()) return false;
    out = usable.front();
    return true;
}

Report Evaluate(const Input& in)
{
    Report rep;
    std::set<std::string> coverages, exposures;
    const Context ctx(in);
    rep.keys.reserve(in.keys.size());
    for (const Key& k : in.keys) {
        rep.keys.push_back(EvaluateKeyIn(in, ctx, k));
        coverages.insert(rep.keys.back().coverage);
        exposures.insert(rep.keys.back().exposure);
    }
    rep.coverage = Combine(coverages, {"unknown", "incomplete", "complete"});
    rep.exposure = Combine(exposures, {"known_exposed", "unknown", "no_known_exposure"});
    rep.eligible = Eligible(in);

    Summary& s = rep.summary;
    s.legacyKeyCount = in.keys.size();
    CAmount total = 0, covered = 0;
    bool addressOnly = false;
    for (const KeyReport& k : rep.keys) {
        s.totalUtxos += k.totalUtxos;
        s.coveredUtxos += k.coveredUtxos;
        s.uncoveredUtxos += k.uncovered.size();
        total += k.totalAmount;
        covered += k.coveredAmount;
    }
    for (const Key& k : in.keys) addressOnly = addressOnly || !k.pubkeyKnown;
    s.coveragePercent = total == 0 ? 100 : (int)((__int128)covered * 100 / total);
    s.coverage = rep.coverage;
    s.exposure = rep.exposure;
    std::vector<std::string>& why = s.blockingReasons;
    if (!in.facts.synced) why.push_back("not_synced");
    if (!in.facts.scanComplete) why.push_back("scan_incomplete");
    if (in.facts.prunedHistory) why.push_back("pruned_history");
    if (addressOnly) why.push_back("pubkey_unknown");
    if (rep.coverage == "incomplete") why.push_back("coverage_incomplete");
    if (rep.coverage == "unknown") why.push_back("coverage_unknown");
    if (!in.group.present) {
        why.push_back("no_group");
        s.releaseReady = false;
        return rep;
    }

    const int next = in.chain.tip + 1;
    std::unordered_map<std::string, const Plan*> plans;
    for (const Plan& p : in.plans) plans[p.id] = &p;
    OutpointMap<const Coin*> coins;
    coins.reserve(in.coins.size());
    for (const Coin& c : in.coins) coins[c.outpoint] = &c;
    for (const Batch& b : in.group.batches) {
        std::vector<Coin> inputs;
        const auto pit = plans.find(b.planId);
        if (pit != plans.end())
            for (const COutPoint& o : pit->second->inputs) {
                const auto cit = coins.find(o);
                if (cit != coins.end()) inputs.push_back(*cit->second);
            }
        BatchReport r;
        r.planId = b.planId;
        r.sweep = b.sweep;
        Funding f;
        r.hasChosen = ChooseFunding(in.chain, b.fundings, inputs, f);
        if (r.hasChosen) r.chosen = f.outpoint;
        r.released = b.sweep == Sweep::MEMPOOL || b.sweep == Sweep::CONFIRMED;
        const bool mature = r.hasChosen && MatureAt(in.chain, f.height);
        r.funded = r.released || r.hasChosen;
        r.mature = r.released || mature;
        r.activation = next >= in.chain.activationHeight;
        for (const Coin& c : inputs) r.coinbaseImmature = r.coinbaseImmature || IsImmature(c, next, in.chain.coinbaseMaturity);
        if (!r.hasChosen)
            for (const Funding& x : b.fundings) r.notOlder = r.notOlder || (ConfirmedFunding(in.chain, x) && !Older(inputs, x));
        r.templateValid = b.templateValid;
        r.conflict = b.sweep == Sweep::CONFLICTED || b.legacySpentElsewhere;
        if (r.hasChosen) {
            r.hasFee = true;
            r.fee = f.amount - b.outputValue;
            for (const Coin& c : inputs) r.fee += c.value;
        }
        r.feeOver = r.hasFee && in.group.hasMaxFee && r.fee > in.group.maxFee;
        r.ready = !r.released && !r.conflict && r.funded && mature && r.activation && !r.coinbaseImmature &&
                  r.templateValid && !r.feeOver;
        rep.batches.push_back(r);
    }
    std::vector<const BatchReport*> remaining;
    bool conflict = false, anyReleased = false, allConfirmed = true;
    for (const BatchReport& b : rep.batches) {
        if (!b.released) remaining.push_back(&b);
        conflict = conflict || b.conflict;
        anyReleased = anyReleased || b.released;
        allConfirmed = allConfirmed && b.sweep == Sweep::CONFIRMED;
        s.fundedBatches += b.funded;
        s.matureBatches += b.mature;
        s.readyBatches += b.ready;
    }
    s.totalBatches = rep.batches.size();
    auto any = [&](bool (*pred)(const BatchReport&)) {
        for (const BatchReport* b : remaining)
            if (pred(*b)) return true;
        return false;
    };
    const bool unfunded = any([](const BatchReport& b) { return !b.funded; });
    const bool notMature = any([](const BatchReport& b) { return !b.mature || !b.activation; });
    const bool coinbase = any([](const BatchReport& b) { return b.coinbaseImmature; });
    s.hasGroupStatus = true;
    if (in.group.cancelled) s.groupStatus = "cancelled";
    else if (allConfirmed) s.groupStatus = "completed";
    else if (conflict) s.groupStatus = "conflicted";
    else if (in.group.reorgPending) s.groupStatus = "reorg_pending";
    else if (anyReleased) s.groupStatus = "partially_released";
    else if (rep.coverage == "incomplete" || unfunded) s.groupStatus = "awaiting_funding";
    else if (notMature) s.groupStatus = "awaiting_maturity";
    else if (coinbase) s.groupStatus = "awaiting_coinbase_maturity";
    else if (rep.coverage == "unknown") s.groupStatus = "awaiting_maturity";
    else s.groupStatus = "ready";

    if (in.group.cancelled) why.push_back("cancelled");
    if (conflict) why.push_back("conflicted");
    if (in.group.reorgPending) why.push_back("reorg_pending");
    if (remaining.empty()) why.push_back("nothing_to_release");
    if (unfunded) why.push_back("batch_unfunded");
    if (any([](const BatchReport& b) { return b.funded && !b.mature; })) why.push_back("funding_immature");
    if (any([](const BatchReport& b) { return !b.activation; })) why.push_back("activation_not_reached");
    if (coinbase) why.push_back("coinbase_immature");
    if (any([](const BatchReport& b) { return b.notOlder; })) why.push_back("input_not_older");
    if (any([](const BatchReport& b) { return !b.templateValid; })) why.push_back("template_missing");
    if (in.group.stateful && in.group.sizedForStateful && in.group.statefulRemaining < (int)remaining.size())
        why.push_back("signing_capacity");
    if (any([](const BatchReport& b) { return b.feeOver; })) why.push_back("fee_limit");
    s.releaseReady = why.empty();
    return rep;
}

namespace {
int64_t CompactSizeLen(uint64_t n) { return n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffULL ? 5 : 9; }
int64_t CeilDiv(int64_t a, int64_t b) { return (a + b - 1) / b; }
} // namespace

int64_t SweepWeight(size_t inputs, int64_t inputBytes, const BatchParams& p)
{
    // n legacy inputs, the commitment input (41 bytes, empty scriptSig), the
    // one 43-byte output; every legacy input has an empty witness (1 byte).
    const int64_t stripped = 4 + CompactSizeLen(inputs + 1) + inputBytes + 41 + 1 + 43 + 4;
    return 4 * stripped + 2 + (int64_t)inputs + p.releaseWitnessBytes;
}

int64_t RefundVsize(const BatchParams& p) { return CeilDiv(4 * (4 + 1 + 41 + 1 + 43 + 4) + 2 + p.releaseWitnessBytes, 4); }

CAmount EstimateCommitment(int64_t vsize, const BatchParams& p)
{
    const CAmount sweep = CeilDiv(p.feeRate * vsize, 1000);
    const CAmount refund = CeilDiv(p.feeRate * RefundVsize(p), 1000) + p.dust;
    return std::max(p.minCommitment, std::max(sweep, refund));
}

bool PlanBatches(const std::vector<Coin>& coins, const BatchParams& p, std::vector<PlannedBatch>& out, std::string& error)
{
    out.clear();
    PlannedBatch cur;
    int64_t bytes = 0, sigops = 0;
    auto fits = [&](size_t n, int64_t b, int64_t s) {
        return SweepWeight(n, b, p) <= p.maxWeight && p.releaseCost + (int64_t)n <= p.maxCost && s <= p.maxSigopsCost;
    };
    auto close = [&]() {
        cur.weight = SweepWeight(cur.coins.size(), bytes, p);
        cur.vsize = CeilDiv(cur.weight, 4);
        cur.cost = p.releaseCost + cur.coins.size();
        cur.estFee = EstimateCommitment(cur.vsize, p);
        out.push_back(cur);
        cur = PlannedBatch();
        bytes = sigops = 0;
    };
    for (size_t i = 0; i < coins.size(); ++i) {
        const int64_t size = coins[i].form == Form::UNCOMPRESSED ? p.inputBytesUncompressed : p.inputBytesCompressed;
        if (!fits(cur.coins.size() + 1, bytes + size, sigops + p.inputSigopsCost)) {
            if (cur.coins.empty() || !fits(1, size, p.inputSigopsCost)) {
                error = "A legacy coin does not fit in an empty sweep: " + OutpointText(coins[i].outpoint);
                out.clear();
                return false;
            }
            close();
        }
        cur.coins.push_back(i);
        cur.legacyTotal += coins[i].value;
        bytes += size;
        sigops += p.inputSigopsCost;
    }
    if (!cur.coins.empty()) close();
    return true;
}

std::string GroupId(std::vector<COutPoint> outpoints, const uint256& migrationRoot)
{
    std::sort(outpoints.begin(), outpoints.end(), OutpointLess);
    CSHA256 h;
    for (const COutPoint& o : outpoints) {
        unsigned char n[4] = {(unsigned char)o.n, (unsigned char)(o.n >> 8), (unsigned char)(o.n >> 16),
                              (unsigned char)(o.n >> 24)};
        h.Write(o.hash.begin(), 32).Write(n, 4);
    }
    h.Write(migrationRoot.begin(), 32);
    unsigned char out[32];
    h.Finalize(out);
    return HexStr(out, out + 32);
}

const char* FundingStateName(FundingState s)
{
    switch (s) {
    case FundingState::UNSPENT: return "unspent";
    case FundingState::SPENT_SWEEP: return "spent_sweep";
    case FundingState::SPENT_REFUND: return "spent_refund";
    case FundingState::SPENT_OTHER: return "spent_other";
    case FundingState::PENDING_SWEEP: return "pending_sweep";
    default: return "pending_refund";
    }
}

const char* SweepName(Sweep s)
{
    switch (s) {
    case Sweep::MEMPOOL: return "mempool";
    case Sweep::CONFIRMED: return "confirmed";
    case Sweep::CONFLICTED: return "conflicted";
    default: return "none";
    }
}
} // namespace lkms
