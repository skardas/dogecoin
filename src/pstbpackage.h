// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PSTBPACKAGE_H
#define BITCOIN_PSTBPACKAGE_H

// DIP-PSTB child pays for parent (CPFP): the restricted two transaction
// package [sweep, child]. A sweep whose fee is below the relay floor may
// enter the mempool together with a child that pays for both. Nothing else
// changes: every other transaction, and the sweep alone, follows the
// standalone mempool rules. Built with --enable-dip-regtest only.

#include "amount.h"
#include "primitives/transaction.h"

#include <string>

class CTxMemPool;
class CValidationState;

/** The outcome of AcceptPSTBPackage. Sizes are policy sizes (vbytes): the
 * size the standalone mempool check uses, GetVirtualTransactionSize(weight,
 * sigop cost). Fees are in koinu. */
struct PSTBPackageResult {
    std::string reason;      // "" on success, else a shared reason string
    std::string debug;
    std::string parentError; // the inner reason of a failing parent
    std::string childError;  // the inner reason of a failing child
    bool parentKnown = false, parentConfirmed = false, childKnown = false;
    bool parentAccepted = false, childAccepted = false;
    int parentDoS = 0, childDoS = 0;
    CAmount parentFee = 0, childFee = 0, packageFee = 0, requiredFee = 0;
    unsigned int parentSize = 0, childSize = 0;
};

/** Accept [parent, child] into the mempool: both or neither. If the parent is
 * in the mempool or confirmed already, the child is checked as a normal
 * transaction. nAbsurdFee limits the package fee (0 = none); maxFeeRate limits
 * the package fee rate (0 = none). fDryRun runs the checks, the signatures
 * included, but adds nothing. nAcceptTime: the mempool entry time (0 = now).
 * Requires cs_main. */
bool AcceptPSTBPackage(CTxMemPool& pool, const CTransactionRef& parent, const CTransactionRef& child,
                       PSTBPackageResult& result, const CAmount nAbsurdFee = 0,
                       const CFeeRate& maxFeeRate = CFeeRate(0), bool fDryRun = false, int64_t nAcceptTime = 0);

/** The cheap checks of a sweep as a package parent, no signatures: PSTB
 * shape, size, standardness, finality, inputs confirmed and unspent, no
 * conflict. Used before a sweep is kept for a later child. Requires cs_main. */
bool PrecheckPSTBPackageParent(CTxMemPool& pool, const CTransactionRef& tx, std::string& reason);

/** The shape of a PSTB sweep: version 2, at least two inputs, the last one a
 * commitment spend, and exactly one P2MR output. */
bool IsPSTBSweepShape(const CTransaction& tx);

/** True if the standalone mempool check refused a transaction only for its
 * fee: "mempool min fee not met", "insufficient priority" or "rate limited
 * free transaction". */
bool IsFeeFloorReject(const CValidationState& state);

/** "" if the child has exactly one input, output 0 of the parent, and the two
 * share no input; else "package-duplicate" or "package-topology". */
std::string CheckPSTBPackageTopology(const CTransaction& parent, const CTransaction& child);

enum class PSTBFeeResult { OK, TOO_LOW, OUT_OF_RANGE };

/** The package fee rule:
 *   required = max(minRelayFee.GetFee(ps + cs) + parentDust + childDust,
 *                  mempoolMinFee.GetFee(ps + cs))
 * OK iff parentFee + childFee >= required. OUT_OF_RANGE if an amount is
 * outside MoneyRange or a size is not in (0, MAX_BLOCK_WEIGHT]. */
PSTBFeeResult CheckPSTBPackageFee(CAmount parentFee, CAmount childFee, int64_t parentSize, int64_t childSize,
                                  CAmount parentDust, CAmount childDust, const CFeeRate& minRelayFee,
                                  const CFeeRate& mempoolMinFee, CAmount& packageFee, CAmount& requiredFee);

namespace pstbpackage {
/** Hook in AcceptToMemoryPoolWorker: true while a package member is being
 * added, so its wallet notification waits until both are in. */
bool HoldNotification(const uint256& hash);
/** Hook in LoadMempool: keep a sweep refused for its fee, and try it again
 * with its child (saved after it). On a failed package, state says why. */
void LoadMempoolTx(const CTransactionRef& tx, int64_t nTime, CValidationState& state);
}

#endif // BITCOIN_PSTBPACKAGE_H
