// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Legacy Key Migration Safety (LKMS) in the Core wallet: which coins belong
// to the same legacy key, whether the PSTB plans cover them all, whether the
// key was already exposed, migration groups with several batches, and a
// migration lock that keeps protected coins out of normal spends.
//
// Wallet policy only. Nodes accept every consensus-valid sweep, also one that
// leaves coins of its key behind. The migration lock cannot stop another
// wallet that holds the same key.
#ifndef DOGECOIN_WALLET_LKMSWALLET_H
#define DOGECOIN_WALLET_LKMSWALLET_H

#include "amount.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "wallet/lkms.h"

#include <string>
#include <vector>

class CRPCTable;
class CScript;
class UniValue;

namespace dipwallet {
struct PSTBPlanInfo;
}

namespace lkmswallet {

// key_id: hex of the 33-byte compressed public key, for either form.
std::string KeyIdOf(const CPubKey& pub);

// Batch limits from the node's own functions and constants: the standard
// weight limit, the PSTB per-transaction verification budget, the SHRINCS
// release signature cost and size (stateful at `depth`, or stateless),
// worst-case legacy input sizes and their sigops. No pure helper; no locks.
lkms::BatchParams DeriveBatchParams(bool stateful, unsigned depth, CAmount feeRate);
// A sweep shaped like a real one with worst-case signatures (for tests).
CMutableTransaction WorstCaseSweep(size_t inputs, size_t uncompressed, bool stateful, unsigned depth);

// --- wallet side: every function below needs cs_main and cs_wallet -------

// pstbprepare by default: the given coins plus every other eligible coin of
// their legacy keys (both address forms), not already in another active
// plan. `added` gets the extra coins. Throws if the plan would still leave a
// coin of its keys uncovered, or coverage is unknown, unless allowIncomplete.
std::vector<COutPoint> ExpandPlanInputs(const std::vector<COutPoint>& given, bool allowIncomplete,
                                        std::vector<COutPoint>& added, UniValue* report);
// pstbrelease and the GUI release, before the migration key signs: every
// coin of the plan's keys is in this plan or in another active plan that has
// a usable commitment, coverage is known, the plan is not cancelled and the
// fee is within -maxtxfee. Throws JSONRPCError unless the override is given.
void CheckReleaseSafety(const dipwallet::PSTBPlanInfo& plan, CAmount fee, bool allowIncomplete, bool allowHighFee,
                        UniValue* report);
void CheckRefundSafety(CAmount fee, bool allowHighFee);
// The plan was cancelled with cancelpstbgroup (or in the dialog).
// Tell the key index that the PSTB plans changed (a plan was written).
void Invalidate();
bool IsPlanCancelled(const uint256& planId);
// Record exposure evidence for the keys of these inputs before a sweep or
// another spend is broadcast. Evidence is never removed.
void NoteExposure(const CTransaction& tx, const std::string& kind);

// Coin selection, change and sends skip coins under the migration lock and
// other coins of a protected key (the dipwallet coin filter).
bool IsMigrationLocked(const COutPoint& p);
bool IsProtectedScript(const CScript& script);
// The reason a normal spend of this P2PKH output is refused, or "".
std::string ProtectedKeyMessage(const CScript& script);

// For the GUI: a coverage report of the keys of these coins (or plans).
struct CoverageView {
    lkms::Report report;
    std::vector<std::string> addresses; // both addresses of every key
    CAmount totalAmount = 0, coveredAmount = 0;
    std::vector<lkms::PlannedBatch> batches; // a proposal for the eligible coins
    std::vector<lkms::Coin> batchCoins;
    CAmount estFee = 0;
};
CoverageView InspectCoins(const std::vector<COutPoint>& seeds, const std::vector<uint256>& targetPlans);
// Groups for the GUI.
struct GroupView {
    std::string id;
    lkms::Report report;
    std::vector<uint256> plans;
    std::vector<int> blocksLeft;   // per batch, until its chosen funding can release (0 = ready)
    CAmount totalAmount = 0, estFee = 0;
    std::vector<std::string> addresses;
    bool cancelled = false;
};
std::vector<GroupView> ListGroups();
// The group of a plan, or "".
std::string GroupOfPlan(const uint256& planId);
// The highest total fee a migration of this plan may pay: the group's own
// max_fee (if the plan is in a group) and -maxtxfee unless allowHighFee.
// MAX_MONEY if neither applies. Used by createpstbcpfp for the package fee.
CAmount PlanMaxFee(const uint256& planId, bool allowHighFee);
// The warning shown when a migration leaves coins of its key uncovered.
extern const char* INCOMPLETE_WARNING;

void RegisterLKMSRPCCommands(CRPCTable& t);
} // namespace lkmswallet

#endif
