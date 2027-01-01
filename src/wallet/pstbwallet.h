// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// DIP-PSTB wallet steps shared by the RPCs and the GUI. Every function
// needs cs_main and cs_wallet; signing ones need an unlocked wallet. On
// failure they throw the same JSONRPCError objects as the RPCs.
#ifndef DOGECOIN_WALLET_PSTBWALLET_H
#define DOGECOIN_WALLET_PSTBWALLET_H

#include "amount.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "uint256.h"

#include <string>
#include <utility>
#include <vector>

class UniValue;

namespace dipwallet {
struct Entry;

struct PSTBPlanInfo {
    uint256 id;              // C, the plan id
    uint256 root;            // commitment root: pay OP_2 <root>
    CAmount amount = 0;      // commitment value the wallet plans to pay (the sweep fee)
    uint32_t locktime = 0;   // H_S - 1
    std::vector<COutPoint> inputs;
    CAmount inputTotal = 0;
    CAmount outputValue = 0; // V, the value of the one output of the template
    uint256 migrationRoot;   // the sweep and the refund pay OP_2 <migrationRoot>
    bool stateful = false;   // the migration key may sign statefully
    CScript Script() const { return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end()); }
};

// How pstbprepare picks the migration key and the template.
struct PSTBPrepareOptions {
    int stateful = -1;          // -1: not given. 0 or 1: must match a reused key
    bool reuse = false;         // use the existing wallet key migrationRoot
    uint256 migrationRoot;
    CAmount outputValue = 0;    // V; 0 means the sum of the legacy coins
    // Legacy Key Migration Safety (lkmswallet.h): by default the plan gets
    // every other eligible coin of its legacy keys too, and is refused if a
    // coin of those keys would stay uncovered. allowIncomplete keeps the given
    // coins only. `coverage` (optional) gets the coverage report.
    bool allowIncomplete = false;
    UniValue* coverage = nullptr;
};

std::vector<PSTBPlanInfo> ListPSTBPlans();
// The same without side effects (ListPSTBPlans also unlocks the coins of
// refunded and cancelled plans).
std::vector<PSTBPlanInfo> LoadPSTBPlans();
// The legacy keys sign now. The one output pays to the migration key: a new
// one by default (best for privacy), or an existing policy B key of this
// wallet. The same template with the same key gives the same plan again;
// `existing` is then set.
PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, CAmount amount, const PSTBPrepareOptions& options,
                         bool* existing = nullptr);
inline PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, CAmount amount, bool stateful)
{
    PSTBPrepareOptions options;
    options.stateful = stateful ? 1 : 0;
    return PreparePSTB(inputs, amount, options);
}
// Sign a release or refund. `ready` says whether this node accepts it in the next block.
// The release adds the commitment; fee = the commitment value plus any part of
// the coins that the template leaves out. Both refuse before signing while a
// transaction that spends one of the inputs waits in the mempool. With
// `replace`, a release may replace a waiting sweep of the same plan that
// used another, smaller commitment (a higher fee). Before the migration key
// signs, the release runs the wallet's migration safety checks
// (lkmswallet::CheckReleaseSafety) unless allowIncomplete; a fee above
// -maxtxfee needs allowHighFee.
CMutableTransaction ReleasePSTB(const uint256& id, const COutPoint& funding, CAmount& fee, bool& ready,
                                bool replace = false, bool allowIncomplete = false, bool allowHighFee = false,
                                UniValue* coverage = nullptr);
CMutableTransaction RefundPSTB(const uint256& id, const COutPoint& funding, CAmount fee, bool& ready,
                               bool allowHighFee = false);
// An unspent output paying the plan's commitment that this wallet knows
// about; height is 0 while it is unconfirmed. The oldest confirmed one wins.
bool FindPSTBFunding(const PSTBPlanInfo& plan, COutPoint& funding, int& height);

// One funding (commitment output) of a plan. A plan can have many: each has
// its own outpoint, value, age, release height and refund height.
enum class PSTBFundingState {
    UNCONFIRMED,    // in the mempool
    WAITING,        // the release is not valid yet
    READY,          // the release is valid in the next block
    REFUND_WAITING, // the plan cannot use it any more (its coins moved); refund later
    REFUNDABLE,     // the plan cannot use it any more; the refund is valid now
    UNUSABLE,       // confirmed before H_C: never a PSTB commitment
    SWEEP_PENDING,  // a sweep that spends it waits in the mempool
    REFUND_PENDING, // a refund that spends it waits in the mempool
    SWEPT,          // spent by this plan's sweep
    REFUNDED,       // spent by a refund
    SPENT,          // spent by another transaction
};
struct PSTBFunding {
    COutPoint outpoint;
    CAmount amount = 0;
    int height = 0;    // confirmation height, 0 while unconfirmed
    int releaseAt = 0; // first block of the release: max(H_S, h + N)
    int refundAt = 0;  // first block of the refund: h + 30 N
    PSTBFundingState state = PSTBFundingState::UNCONFIRMED;
    bool canRelease = false; // the release is valid in the next block
    bool canRefund = false;  // the refund is valid in the next block
    uint256 spentBy;         // the spending transaction, if any
    bool Unspent() const
    {
        return state != PSTBFundingState::SWEPT && state != PSTBFundingState::REFUNDED && state != PSTBFundingState::SPENT;
    }
    bool Pending() const { return state == PSTBFundingState::SWEEP_PENDING || state == PSTBFundingState::REFUND_PENDING; }
};
// Every funding of the plan that this wallet knows about, also spent ones:
// confirmed ones first, oldest first.
std::vector<PSTBFunding> ListPSTBFundings(const PSTBPlanInfo& plan);
const char* PSTBFundingStateName(PSTBFundingState state);

// Pure helpers (no locks).
int PSTBReleaseHeight(int height, int hs, int delay);
int PSTBRefundHeight(int height, int refundDelay);
// The state of a confirmed, unspent funding at `next` (the next block).
// `sweepPossible`: the plan's legacy coins are unspent and older than the
// funding. `hc`: the first protected commitment block.
PSTBFundingState PSTBUnspentState(int height, int next, int hc, int hs, int delay, int refundDelay,
                                  bool sweepPossible, bool& canRelease, bool& canRefund);
// The default funding of a release (the oldest ready one, else the oldest
// confirmed unspent one) and of a refund (the oldest refundable one, else the
// oldest confirmed unspent one). Pending ones are skipped.
bool ChooseReleaseFunding(const std::vector<PSTBFunding>& fundings, COutPoint& out);
bool ChooseRefundFunding(const std::vector<PSTBFunding>& fundings, COutPoint& out);
// True if tx is the sweep of this plan: the template inputs, then a commitment
// whose body starts with the plan id C. Another plan with the same coins and
// the same migration key has another C.
bool IsPSTBSweepOf(const PSTBPlanInfo& plan, const CTransaction& tx);
// "" if `entry` can be the migration key of a new plan, else the reason.
// stateful: -1 (not given), 0 or 1.
std::string CheckMigrationEntry(const Entry& entry, int stateful);

// What happened to the plan's legacy coins: OPEN (all unspent), PENDING (a
// spend waits in the mempool), RELEASED (the plan's sweep confirmed),
// CANCELLED (a legacy coin was spent by another transaction, also the sweep
// of another plan) or REFUNDED (a refund of the commitment confirmed and no
// other funding is left; checked before the legacy coins, so a later spend of
// the freed coins does not change it). ListPSTBPlans unlocks the legacy coins
// of a refunded plan unless another plan uses them.
enum class PSTBState { OPEN, PENDING, RELEASED, CANCELLED, REFUNDED };
PSTBState GetPSTBState(const PSTBPlanInfo& plan);
// The confirmed refund of the plan's commitment: its output and value.
bool FindPSTBRefund(const PSTBPlanInfo& plan, COutPoint& refund, CAmount& value);
// The status word of listpstbplans: open (waiting for funding), funded,
// ready (the release is valid in the next block), pending, released,
// cancelled or refunded.
std::string PSTBStatus(const PSTBPlanInfo& plan);
const char* PSTBStateName(PSTBState state);
// True if an unconfirmed transaction in the mempool spends `p`.
bool SpentInMempool(const COutPoint& p);
} // namespace dipwallet

#endif
