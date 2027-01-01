// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pstbpackage.h"

#include "chainparams.h"
#include "coins.h"
#include "consensus/consensus.h"
#include "consensus/validation.h"
#include "dogecoin-fees.h"
#include "policy/policy.h"
#include "script/interpreter.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "validation.h"
#include "validationinterface.h"

#include "dip.h"

#include <map>
#include <set>

bool IsPSTBSweepShape(const CTransaction& tx)
{
    // dip::Check does the full check; this is only the shape.
    return tx.nVersion == 2 && tx.vin.size() >= 2 && tx.vout.size() == 1 &&
           dip::IsRoot(tx.vout[0].scriptPubKey) && dip::pstb::IsCommitmentSpend(tx.vin.back());
}

bool IsFeeFloorReject(const CValidationState& state)
{
    if (state.GetRejectCode() != REJECT_INSUFFICIENTFEE)
        return false;
    const std::string& r = state.GetRejectReason();
    return r == "mempool min fee not met" || r == "insufficient priority" || r == "rate limited free transaction";
}

std::string CheckPSTBPackageTopology(const CTransaction& parent, const CTransaction& child)
{
    if (parent.GetHash() == child.GetHash() || parent.GetWitnessHash() == child.GetWitnessHash())
        return "package-duplicate";
    std::set<COutPoint> inputs;
    for (const CTxIn& in : parent.vin) {
        if (!inputs.insert(in.prevout).second)
            return "package-duplicate";
        // The parent cannot spend the child (no cycles).
        if (in.prevout.hash == child.GetHash())
            return "package-topology";
    }
    for (const CTxIn& in : child.vin)
        if (inputs.count(in.prevout))
            return "package-duplicate";
    if (child.vin.size() != 1 || child.vin[0].prevout != COutPoint(parent.GetHash(), 0))
        return "package-topology";
    return "";
}

PSTBFeeResult CheckPSTBPackageFee(CAmount parentFee, CAmount childFee, int64_t parentSize, int64_t childSize,
                                  CAmount parentDust, CAmount childDust, const CFeeRate& minRelayFee,
                                  const CFeeRate& mempoolMinFee, CAmount& packageFee, CAmount& requiredFee)
{
    packageFee = 0;
    requiredFee = 0;
    if (!MoneyRange(parentFee) || !MoneyRange(childFee) || !MoneyRange(parentDust) || !MoneyRange(childDust) ||
        parentSize <= 0 || childSize <= 0 || parentSize > MAX_BLOCK_WEIGHT || childSize > MAX_BLOCK_WEIGHT)
        return PSTBFeeResult::OUT_OF_RANGE;
    // Both are at most MAX_MONEY, so the sum cannot overflow.
    packageFee = parentFee + childFee;
    if (!MoneyRange(packageFee))
        return PSTBFeeResult::OUT_OF_RANGE;
    const int64_t size = parentSize + childSize;
    // The same rounding as the standalone check: CFeeRate::GetFee.
    CAmount relay = minRelayFee.GetFee(size);
    if (!MoneyRange(relay))
        relay = MAX_MONEY;
    CAmount floor = relay + parentDust + childDust;
    if (!MoneyRange(floor))
        floor = MAX_MONEY;
    CAmount dynamic = mempoolMinFee.GetFee(size);
    if (!MoneyRange(dynamic))
        dynamic = MAX_MONEY;
    requiredFee = std::max(floor, dynamic);
    return packageFee >= requiredFee ? PSTBFeeResult::OK : PSTBFeeResult::TOO_LOW;
}

namespace {
// Package members whose wallet notification waits (see HoldNotification).
std::set<uint256> setHeld;

std::string Inner(const CValidationState& state)
{
    return state.GetRejectReason().empty() ? "unknown" : state.GetRejectReason();
}

int DoSOf(const CValidationState& state)
{
    int nDoS = 0;
    return state.IsInvalid(nDoS) ? nDoS : 0;
}

bool IsConflictReason(const std::string& r)
{
    return r == "txn-mempool-conflict" || r == "bad-txns-spends-conflicting-tx" || r == "insufficient fee" ||
           r == "too many potential replacements" || r == "replacement-adds-unconfirmed";
}

// The policy size: the size the standalone check uses for its fee floor.
unsigned int PolicySize(const CTransaction& tx, const CCoinsViewCache& view)
{
    return GetVirtualTransactionSize(GetTransactionWeight(tx), GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS));
}

// The checks of a sweep that need no signature. The view must hold its inputs.
bool ParentCheapChecks(CTxMemPool& pool, const CTransaction& tx, CCoinsViewCache& view, std::string& reason,
                       CValidationState& state)
{
    if (!CheckTransaction(tx, state) || tx.IsCoinBase()) {
        reason = "parent-invalid:" + Inner(state);
        return false;
    }
    std::string why;
    if (fRequireStandard && !IsStandardTx(tx, why, true)) {
        reason = "parent-invalid:" + why;
        return false;
    }
    if (!CheckFinalTx(tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) {
        reason = "parent-invalid:non-final";
        return false;
    }
    {
        LOCK(pool.cs);
        for (const CTxIn& in : tx.vin) {
            if (pool.mapNextTx.count(in.prevout)) {
                reason = "package-conflict";
                return false;
            }
            if (pool.exists(in.prevout.hash)) {
                // A sweep spends confirmed coins only.
                reason = "package-topology";
                return false;
            }
        }
    }
    if (!view.HaveInputs(tx)) {
        reason = "missing-inputs";
        return false;
    }
    if (!CheckSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) {
        reason = "parent-invalid:non-BIP68-final";
        return false;
    }
    int64_t budget = 0;
    if (!dip::Check(tx, view, chainActive.Height() + 1, budget, false, true)) {
        reason = "parent-invalid:bad-dip-spend";
        return false;
    }
    if (fRequireStandard && !AreInputsStandard(tx, view)) {
        reason = "parent-invalid:bad-txns-nonstandard-inputs";
        return false;
    }
    if (GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS) > MAX_STANDARD_TX_SIGOPS_COST) {
        reason = "parent-invalid:bad-txns-too-many-sigops";
        return false;
    }
    if (!Consensus::CheckTxInputs(Params(), tx, state, view, GetSpendHeight(view))) {
        reason = "parent-invalid:" + Inner(state);
        return false;
    }
    return true;
}

// Scripts and signatures of one transaction against `view` (dry run only;
// the real admission leaves them to AcceptToMemoryPool).
bool ScriptChecks(const CTransaction& tx, const CCoinsViewCache& view, CValidationState& state)
{
    int64_t checked = 0;
    if (!dip::Check(tx, view, chainActive.Height() + 1, checked, true, true))
        return state.Invalid(false, REJECT_INVALID, "bad-dip-spend");
    PrecomputedTransactionData txdata(tx);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2SH;
    return CheckInputs(tx, state, view, true, flags, true, txdata);
}

// Add `tx` with AcceptToMemoryPool. `bump` is a temporary fee delta that
// lets a below-floor sweep pass the standalone fee floor; it is removed
// again at once, so the mempool holds the sweep with its real fee.
bool AddOne(CTxMemPool& pool, const CTransactionRef& tx, bool fLimitFree, bool fOverrideMempoolLimit,
            CAmount nAbsurdFee, int64_t nAcceptTime, CAmount bump, CValidationState& state, bool& fMissingInputs)
{
    const uint256& hash = tx->GetHash();
    std::pair<double, CAmount> old(0, 0);
    bool hadDelta = false;
    if (bump) {
        LOCK(pool.cs);
        auto it = pool.mapDeltas.find(hash);
        if (it != pool.mapDeltas.end()) {
            hadDelta = true;
            old = it->second;
        }
        pool.mapDeltas[hash].second = old.second + bump;
    }
    const bool ok = AcceptToMemoryPoolWithTime(pool, state, tx, fLimitFree, &fMissingInputs, nAcceptTime, NULL,
                                               fOverrideMempoolLimit, nAbsurdFee);
    if (bump) {
        LOCK(pool.cs);
        if (hadDelta)
            pool.mapDeltas[hash] = old;
        else
            pool.mapDeltas.erase(hash);
        auto it = pool.mapTx.find(hash);
        if (it != pool.mapTx.end()) // no relative in the mempool yet
            pool.mapTx.modify(it, update_fee_delta(old.second));
    }
    return ok;
}

bool AcceptInner(CTxMemPool& pool, const CTransactionRef& parent, const CTransactionRef& child,
                 PSTBPackageResult& res, const CAmount nAbsurdFee, const CFeeRate& maxFeeRate, bool fDryRun,
                 int64_t nAcceptTime, std::vector<uint256>& vUncache)
{
    AssertLockHeld(cs_main);
    const uint256 parentHash = parent->GetHash();
    const uint256 childHash = child->GetHash();

    // 1. Structure and topology, before any coin lookup.
    res.reason = CheckPSTBPackageTopology(*parent, *child);
    if (!res.reason.empty())
        return false;

    // 2. Transactions this node already has.
    res.parentKnown = pool.exists(parentHash);
    res.childKnown = pool.exists(childHash);
    if (!res.parentKnown) {
        const CCoins* coins = pcoinsTip->AccessCoins(parentHash);
        res.parentConfirmed = coins && !coins->IsPruned();
    }
    if (res.childKnown)
        return true; // its parent is in the mempool or confirmed
    if (res.parentKnown || res.parentConfirmed) {
        // The child is a normal transaction now. It gets no replacement.
        {
            LOCK(pool.cs);
            if (pool.mapNextTx.count(child->vin[0].prevout)) {
                res.reason = "package-conflict";
                return false;
            }
            CCoinsViewMemPool viewMemPool(pcoinsTip, pool);
            CCoinsViewCache view(&viewMemPool);
            if (view.HaveInputs(*child)) {
                res.childFee = view.GetValueIn(*child) - child->GetValueOut();
                res.childSize = PolicySize(*child, view);
                auto it = pool.mapTx.find(parentHash);
                if (maxFeeRate > CFeeRate(0) && it != pool.mapTx.end() && res.childSize &&
                    CFeeRate(it->GetModFeesWithAncestors() + res.childFee, it->GetSizeWithAncestors() + res.childSize) > maxFeeRate) {
                    res.reason = "max-fee-exceeded";
                    return false;
                }
            }
        }
        if (fDryRun)
            return true;
        CValidationState state;
        bool fMissingInputs = false;
        if (!AddOne(pool, child, true, false, nAbsurdFee, nAcceptTime, 0, state, fMissingInputs)) {
            res.childError = fMissingInputs ? "missing-inputs" : Inner(state);
            res.childDoS = DoSOf(state);
            res.debug = state.GetDebugMessage();
            if (IsFeeFloorReject(state))
                res.reason = "package-fee-too-low";
            else if (IsConflictReason(state.GetRejectReason()))
                res.reason = "package-conflict";
            else if (state.GetRejectReason() == "mempool full")
                res.reason = "package-mempool-full";
            else if (state.GetRejectReason() == "absurdly-high-fee")
                res.reason = "max-fee-exceeded";
            else
                res.reason = fMissingInputs ? "missing-inputs" : "child-invalid:" + res.childError;
            return false;
        }
        res.childAccepted = true;
        return true;
    }

    // 3. The restricted path: neither transaction is in the mempool.
    if (PSTBPhaseAt(chainActive.Height() + 1) != PSTBPhase::MANDATORY || !IsPSTBSweepShape(*parent)) {
        res.reason = "package-not-pstb-pair";
        return false;
    }
    const int64_t nLimitAncestors = GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
    const int64_t nLimitDescendants = GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
    const int64_t nMaxPackageSize = std::min<int64_t>(GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT),
                                                      GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)) * 1000;
    // Size limits before any coin lookup or signature check.
    if (GetTransactionWeight(*parent) > MAX_STANDARD_TX_WEIGHT || GetTransactionWeight(*child) > MAX_STANDARD_TX_WEIGHT ||
        GetVirtualTransactionSize(*parent) + GetVirtualTransactionSize(*child) > nMaxPackageSize ||
        nLimitAncestors < 2 || nLimitDescendants < 2) {
        res.reason = "package-too-large";
        return false;
    }

    // 4. Cheap checks: the parent against the UTXO set, the child against a
    // view that holds the parent's outputs.
    for (const CTxIn& in : parent->vin)
        if (!pcoinsTip->HaveCoinsInCache(in.prevout.hash))
            vUncache.push_back(in.prevout.hash);
    CCoinsViewCache view(pcoinsTip);
    {
        CValidationState state;
        if (!ParentCheapChecks(pool, *parent, view, res.reason, state)) {
            res.parentError = res.reason.compare(0, 15, "parent-invalid:") == 0 ? res.reason.substr(15) : res.reason;
            res.parentDoS = DoSOf(state);
            return false;
        }
    }
    res.parentFee = view.GetValueIn(*parent) - parent->GetValueOut();
    res.parentSize = PolicySize(*parent, view);
    view.ModifyNewCoins(parentHash, false)->FromTx(*parent, MEMPOOL_HEIGHT);
    {
        CValidationState state;
        std::string why;
        if (!CheckTransaction(*child, state)) {
            res.childError = Inner(state);
            res.childDoS = DoSOf(state);
        } else if (fRequireStandard && !IsStandardTx(*child, why, true)) {
            res.childError = why;
        } else if (!CheckFinalTx(*child, STANDARD_LOCKTIME_VERIFY_FLAGS)) {
            res.childError = "non-final";
        } else if (!Consensus::CheckTxInputs(Params(), *child, state, view, GetSpendHeight(view))) {
            res.childError = Inner(state);
            res.childDoS = DoSOf(state);
        }
        if (!res.childError.empty()) {
            res.reason = "child-invalid:" + res.childError;
            return false;
        }
    }
    res.childFee = view.GetValueIn(*child) - child->GetValueOut();
    res.childSize = PolicySize(*child, view);

    // 5. The package size and fee.
    if (int64_t(res.parentSize) + res.childSize > nMaxPackageSize) {
        res.reason = "package-too-large";
        return false;
    }
    CAmount parentModified = res.parentFee, childModified = res.childFee;
    double dummy = 0;
    pool.ApplyDeltas(parentHash, dummy, parentModified);
    pool.ApplyDeltas(childHash, dummy, childModified);
    CAmount packageModified = 0;
    const CFeeRate mempoolMinFee = pool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
    const PSTBFeeResult fee = CheckPSTBPackageFee(parentModified, childModified, res.parentSize, res.childSize,
                                                  GetDogecoinDustFee(parent->vout, nDustLimit),
                                                  GetDogecoinDustFee(child->vout, nDustLimit),
                                                  ::minRelayTxFeeRate, mempoolMinFee, packageModified, res.requiredFee);
    res.packageFee = res.parentFee + res.childFee; // both in MoneyRange after CheckTxInputs
    if (fee != PSTBFeeResult::OK) {
        res.reason = "package-fee-too-low";
        res.debug = strprintf("%d < %d", packageModified, res.requiredFee);
        return false;
    }
    if (nAbsurdFee && res.packageFee > nAbsurdFee) {
        res.reason = "max-fee-exceeded";
        res.debug = strprintf("%d > %d", res.packageFee, nAbsurdFee);
        return false;
    }
    if (maxFeeRate > CFeeRate(0) && CFeeRate(packageModified, res.parentSize + res.childSize) > maxFeeRate) {
        res.reason = "max-fee-exceeded";
        return false;
    }

    if (fDryRun) {
        CValidationState state;
        if (!ScriptChecks(*parent, view, state)) {
            res.parentError = Inner(state);
            res.reason = "parent-invalid:" + res.parentError;
            return false;
        }
        if (!ScriptChecks(*child, view, state)) {
            res.childError = Inner(state);
            res.reason = "child-invalid:" + res.childError;
            return false;
        }
        return true;
    }

    // 6. Add both with the standalone code, or neither. cs_main is held all
    // the time, so the tip cannot change in between. The parent skips only
    // the fee floor (a temporary fee delta of the package floor) and the size
    // limit; the child gets every standalone check, the size limit included,
    // which then applies to the package as a whole.
    setHeld.insert(parentHash);
    setHeld.insert(childHash);
    CValidationState state;
    bool fMissingInputs = false;
    bool ok = AddOne(pool, parent, false, true, nAbsurdFee, nAcceptTime, res.requiredFee, state, fMissingInputs);
    if (!ok) {
        res.parentError = fMissingInputs ? "missing-inputs" : Inner(state);
        res.parentDoS = DoSOf(state);
        res.debug = state.GetDebugMessage();
        res.reason = IsConflictReason(state.GetRejectReason()) ? "package-conflict" :
                     fMissingInputs ? "missing-inputs" : "parent-invalid:" + res.parentError;
    } else {
        CValidationState cstate;
        fMissingInputs = false;
        ok = AddOne(pool, child, true, false, nAbsurdFee, nAcceptTime, 0, cstate, fMissingInputs);
        if (!ok) {
            const std::string& r = cstate.GetRejectReason();
            res.childError = fMissingInputs ? "missing-inputs" : Inner(cstate);
            res.childDoS = DoSOf(cstate);
            res.debug = cstate.GetDebugMessage();
            res.reason = IsFeeFloorReject(cstate) ? "package-fee-too-low" :
                         r == "mempool full" ? "package-mempool-full" :
                         r == "too-long-mempool-chain" ? "package-too-large" :
                         IsConflictReason(r) ? "package-conflict" : "child-invalid:" + res.childError;
        } else if (!pool.exists(parentHash) || !pool.exists(childHash)) {
            ok = false;
            res.reason = "package-mempool-full";
        }
        if (!ok) {
            // Removing the parent removes the child too.
            LOCK(pool.cs);
            pool.removeRecursive(*parent, MemPoolRemovalReason::UNKNOWN);
        }
    }
    setHeld.erase(parentHash);
    setHeld.erase(childHash);
    if (!ok)
        return false;
    res.parentAccepted = res.childAccepted = true;
    GetMainSignals().SyncTransaction(*parent, NULL, CMainSignals::SYNC_TRANSACTION_NOT_IN_BLOCK);
    GetMainSignals().SyncTransaction(*child, NULL, CMainSignals::SYNC_TRANSACTION_NOT_IN_BLOCK);
    return true;
}
} // namespace

bool AcceptPSTBPackage(CTxMemPool& pool, const CTransactionRef& parent, const CTransactionRef& child,
                       PSTBPackageResult& result, const CAmount nAbsurdFee, const CFeeRate& maxFeeRate, bool fDryRun,
                       int64_t nAcceptTime)
{
    AssertLockHeld(cs_main);
    result = PSTBPackageResult();
    std::vector<uint256> vUncache;
    const bool ok = AcceptInner(pool, parent, child, result, nAbsurdFee, maxFeeRate, fDryRun,
                                nAcceptTime ? nAcceptTime : GetTime(), vUncache);
    if (!ok) {
        for (const uint256& hash : vUncache)
            pcoinsTip->Uncache(hash);
        LogPrint("mempool", "PSTB package %s + %s rejected: %s%s\n", parent->GetHash().ToString(), child->GetHash().ToString(),
                 result.reason, result.debug.empty() ? "" : " (" + result.debug + ")");
    } else if (result.parentAccepted || result.childAccepted) {
        LogPrint("mempool", "PSTB package %s + %s accepted: fee %d + %d, size %u + %u, required %d%s\n",
                 parent->GetHash().ToString(), child->GetHash().ToString(), result.parentFee, result.childFee,
                 result.parentSize, result.childSize, result.requiredFee,
                 result.parentAccepted ? "" : " (parent already known)");
    }
    return ok;
}

bool PrecheckPSTBPackageParent(CTxMemPool& pool, const CTransactionRef& tx, std::string& reason)
{
    AssertLockHeld(cs_main);
    reason.clear();
    if (PSTBPhaseAt(chainActive.Height() + 1) != PSTBPhase::MANDATORY || !IsPSTBSweepShape(*tx)) {
        reason = "package-not-pstb-pair";
        return false;
    }
    if (GetTransactionWeight(*tx) > MAX_STANDARD_TX_WEIGHT) {
        reason = "package-too-large";
        return false;
    }
    std::vector<uint256> vUncache;
    for (const CTxIn& in : tx->vin)
        if (!pcoinsTip->HaveCoinsInCache(in.prevout.hash))
            vUncache.push_back(in.prevout.hash);
    CCoinsViewCache view(pcoinsTip);
    CValidationState state;
    if (!ParentCheapChecks(pool, *tx, view, reason, state)) {
        for (const uint256& hash : vUncache)
            pcoinsTip->Uncache(hash);
        return false;
    }
    return true;
}

namespace pstbpackage {
bool HoldNotification(const uint256& hash)
{
    return setHeld.count(hash) > 0;
}

void LoadMempoolTx(const CTransactionRef& tx, int64_t nTime, CValidationState& state)
{
    AssertLockHeld(cs_main);
    static std::map<uint256, std::pair<CTransactionRef, int64_t> > mapKept;
    if (IsFeeFloorReject(state) && IsPSTBSweepShape(*tx)) {
        mapKept[tx->GetHash()] = std::make_pair(tx, nTime);
        return;
    }
    if (!state.IsValid() || mempool.exists(tx->GetHash()) || tx->vin.size() != 1)
        return;
    auto it = mapKept.find(tx->vin[0].prevout.hash);
    if (it == mapKept.end())
        return; // a missing parent, as before
    PSTBPackageResult res;
    if (!AcceptPSTBPackage(mempool, it->second.first, tx, res, 0, CFeeRate(0), false, it->second.second))
        state.DoS(0, false, REJECT_NONSTANDARD, res.reason);
    mapKept.erase(it);
}
} // namespace pstbpackage
