// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// DIP-PSTB v2 wallet steps shared by the RPCs and the GUI. Every function
// needs cs_main and cs_wallet; signing ones need an unlocked wallet. On
// failure they throw the same JSONRPCError objects as the RPCs.
#ifndef DOGECOIN_WALLET_PSTBWALLET_H
#define DOGECOIN_WALLET_PSTBWALLET_H

#include "amount.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "uint256.h"

#include <utility>
#include <vector>

namespace dipwallet {
struct PSTBPlanInfo {
    uint256 id;              // C, the plan id
    uint256 root;            // commitment root: pay OP_2 <root>
    CAmount amount = 0;      // exact commitment value B
    bool refund = false;     // has a refund key (72-byte body)
    uint32_t locktime = 0;   // H_S - 1
    std::vector<COutPoint> inputs;
    CAmount inputTotal = 0;
    std::vector<CTxOut> outputs; // payment outputs, without the M output
    CScript Script() const { return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end()); }
};

std::vector<PSTBPlanInfo> ListPSTBPlans();
PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, const std::vector<std::pair<CScript, CAmount> >& outputs,
                         CAmount amount, bool refund, bool stateful, CAmount& fee);
// Sign a release or refund. `ready` says whether this node accepts it in the next block.
CMutableTransaction ReleasePSTB(const uint256& id, const COutPoint& funding, bool& ready);
CMutableTransaction RefundPSTB(const uint256& id, const COutPoint& funding, CAmount fee, bool& ready);
// An unspent output paying the plan's commitment that this wallet knows
// about; height is 0 while it is unconfirmed.
bool FindPSTBFunding(const PSTBPlanInfo& plan, COutPoint& funding, int& height);
} // namespace dipwallet

#endif
