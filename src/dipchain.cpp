// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Regtest DIP code moved out of validation.cpp, miner.cpp and the RPC files.
// Built only with --enable-dip-regtest. See dipchain.h.

#include "dipchain.h"

#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "script/interpreter.h" // dip.h and pstb.h use the script flags
#include "dip.h"
#include "dipaddress.h"
#include "miner.h"
#include "primitives/block.h"
#include "rpc/server.h"
#include "txmempool.h"
#include "univalue.h"
#include "util.h"
#include "validation.h"

#include <algorithm>
#include <stdexcept>

// No activation height is assigned on public networks.
static const int64_t DIP_HEIGHT_UNASSIGNED = 0;

int64_t P2MRHeight()
{
    if (Params().NetworkIDString() == "regtest") return GetArg("-p2mrheight", 0);
    return DIP_HEIGHT_UNASSIGNED;
}

int DipDelay()
{
    const std::string net = Params().NetworkIDString();
    return net == "main" ? 1440 : net == "test" ? 144 : 10;
}

const char* DipHrp()
{
    const std::string net = Params().NetworkIDString();
    return net == "main" ? "doge" : net == "test" ? "tdge" : "dcrt";
}

bool P2MRScheduled()
{
    return P2MRHeight() > 0;
}

// Both witness validation and BIP68 are mandatory from this height.
static bool DipRegtestActive(int height)
{
    return P2MRScheduled() && height >= P2MRHeight();
}

bool IsP2MROutput(const CScript& script)
{
    return dip::IsRoot(script);
}

bool IsPSTBLegacy(const CScript& script)
{
    return dip::Legacy(script);
}

PSTBPhase PSTBPhaseAt(int height)
{
    if (!DipRegtestActive(height) || PSTBHeight() <= 0 || height < PSTBCommitHeight())
        return PSTBPhase::INACTIVE;
    return height >= PSTBHeight() ? PSTBPhase::MANDATORY : PSTBPhase::PREPARING;
}

int64_t PSTBCommitHeight()
{
    if (Params().NetworkIDString() == "regtest") return GetArg("-pstbcommitheight", 0);
    return DIP_HEIGHT_UNASSIGNED;
}

int64_t PSTBHeight()
{
    if (Params().NetworkIDString() == "regtest") return GetArg("-pstbheight", 0);
    return DIP_HEIGHT_UNASSIGNED;
}

uint32_t RefundDelay() { return 30 * DipDelay(); }

bool HasPrematureP2MRPayment(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    if (!P2MRScheduled() || chainActive.Height() >= P2MRHeight()) return false;
    return std::any_of(tx.vout.begin(), tx.vout.end(),
        [](const CTxOut& out) { return dip::IsRoot(out.scriptPubKey); });
}

// Templates are topologically ordered. Keep a prefix so dropping a parent
// can never leave an unspendable child in the block.
int DipTemplatePrefix(const CBlock& block, int height)
{
    CCoinsViewCache view(pcoinsTip);
    int64_t budget = 0;
    unsigned i = 1;
    for (; i < block.vtx.size(); ++i) {
        const CTransaction& tx = *block.vtx[i];
        if (!view.HaveInputs(tx) || !dip::Check(tx, view, height, budget, false, true)) break;
        UpdateCoins(tx, view, height);
    }
    return i;
}

namespace dipchain {

bool WitnessEnabled(const CBlockIndex* pindexPrev)
{
    return pindexPrev && DipRegtestActive(pindexPrev->nHeight + 1);
}

bool MempoolPremature(const CTransaction& tx, bool witnessEnabled, CValidationState& state)
{
    // Relay policy only. Historical blocks may contain unprotected v2 outputs.
    if (!witnessEnabled && P2MRScheduled()) {
        for (const auto& out : tx.vout)
            if (dip::IsRoot(out.scriptPubKey))
                return state.DoS(0, false, REJECT_NONSTANDARD, "premature-p2mr-output");
    }
    return true;
}

bool MempoolFrame(const CTransaction& tx, const CCoinsViewCache& view, bool witnessEnabled, CValidationState& state)
{
    if (witnessEnabled) {
        int64_t budget = 0;
        if (!dip::Check(tx, view, chainActive.Height()+1, budget, false, true))
            return state.Invalid(false, REJECT_INVALID, "bad-dip-spend");
    }
    return true;
}

bool MempoolVerify(const CTransaction& tx, const CCoinsViewCache& view, bool witnessEnabled,
                   unsigned int& scriptVerifyFlags, CValidationState& state)
{
    // Keep expensive signature checks behind the fee and replacement checks.
    if (witnessEnabled) {
        int64_t checked = 0;
        if (!dip::Check(tx, view, chainActive.Height()+1, checked, true, true))
            return state.Invalid(false, REJECT_INVALID, "bad-dip-spend");
        scriptVerifyFlags |= SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2SH;
    }
    return true;
}

bool ConnectBlockPrepass(const CBlock& block, CValidationState& state, CCoinsViewCache& view,
                         const CBlockIndex* pindex, const CChainParams& chainparams,
                         unsigned int& flags, int& nLockTimeFlags)
{
    // The opt-in regtest profile activates BIP68 and BIP147 at H_P.
    // BIP112 and BIP113 keep their existing deployment conditions.
    if (IsWitnessEnabled(pindex->pprev, chainparams.GetConsensus(pindex->nHeight))) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
        flags |= SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_NULLDUMMY;
        // Price the entire candidate before queueing any script checks.
        CCoinsViewCache scratch(&view);
        int64_t budget = 0;
        for (const auto& ref : block.vtx) {
            const auto& candidate = *ref;
            // Report the same block rejection as ConnectBlock before the
            // generic input check can return an empty reject reason.
            if (!candidate.IsCoinBase() && !scratch.HaveInputs(candidate))
                return state.Invalid(false, REJECT_INVALID, "bad-txns-inputs-missingorspent");
            if (!candidate.IsCoinBase() && !Consensus::CheckTxInputs(chainparams, candidate, state, scratch, pindex->nHeight))
                return false;
            if (!dip::Check(candidate, scratch, pindex->nHeight, budget, false, false))
                return state.DoS(100, false, REJECT_INVALID, "bad-dip-frame-or-budget");
            UpdateCoins(candidate, scratch, pindex->nHeight);
        }
    }
    return true;
}

bool ConnectBlockTx(const CTransaction& tx, const CCoinsViewCache& view, int height,
                    unsigned int flags, CValidationState& state)
{
    if (flags & SCRIPT_VERIFY_P2MR) {
        int64_t cost = 0;
        if (!dip::Check(tx, view, height, cost, true, false))
            return state.DoS(100, false, REJECT_INVALID, "bad-dip-spend");
    }
    return true;
}

void UpdateTipMempool(const CBlockIndex* pindexNew, int oldHeight)
{
    if (P2MRScheduled() && (oldHeight > pindexNew->nHeight ||
                           pindexNew->nHeight + 1 == P2MRHeight() ||
                           PSTBPhaseAt(oldHeight + 1) != PSTBPhaseAt(pindexNew->nHeight + 1))) {
        LOCK(mempool.cs);
        CCoinsViewMemPool overlay(pcoinsTip, mempool);
        CCoinsViewCache view(&overlay);
        std::vector<uint256> ids;
        mempool.queryHashes(ids);
        const int next = pindexNew->nHeight + 1;
        for (const auto& id : ids) {
            CTransactionRef tx = mempool.get(id);
            if (!tx) continue;
            int64_t budget = 0;
            if (next < P2MRHeight() ?
                (tx->HasWitness() || std::any_of(tx->vout.begin(), tx->vout.end(),
                    [](const CTxOut& out) { return dip::IsRoot(out.scriptPubKey); })) :
                (!view.HaveInputs(*tx) || !dip::Check(*tx, view, next, budget, true, true)))
                mempool.removeRecursive(*tx, MemPoolRemovalReason::REORG);
        }
    }
}

bool UseWitnessCommitment(const CBlockIndex* pindexPrev, const Consensus::Params& params, bool base)
{
    // Without a P2MR height keep the base rule (segwit deployment settings).
    return P2MRScheduled() ? IsWitnessEnabled(pindexPrev, params) : base;
}

void CheckTemplatePayout(const CBlockIndex* pindexPrev, const Consensus::Params& params, const CScript& scriptPubKey)
{
    if (PSTBPhaseAt(pindexPrev->nHeight + 1) == PSTBPhase::MANDATORY && IsPSTBLegacy(scriptPubKey))
        throw std::runtime_error("PSTB requires a non-P2PKH mining payout");
    if (!IsWitnessEnabled(pindexPrev, params) && P2MRScheduled() && IsP2MROutput(scriptPubKey))
        throw std::runtime_error("P2MR payout before activation");
}

void DipTrimTemplate(CBlock& block, CBlockTemplate& tmpl, int height, CAmount& fees, uint64_t& weight,
                     uint64_t& size, bool sizeAccounting, uint64_t& txCount)
{
    const size_t end = DipTemplatePrefix(block, height);
    while (block.vtx.size() > end) {
        const CTransaction& tx = *block.vtx.back();
        fees -= tmpl.vTxFees.back();
        weight -= GetTransactionWeight(tx);
        if (sizeAccounting) size -= ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        --txCount;
        tmpl.vTxFees.pop_back();
        tmpl.vTxSigOpsCost.pop_back();
        block.vtx.pop_back();
    }
}

bool P2MRPayout(const std::string& address, std::shared_ptr<CReserveScript>& script)
{
    CScript payout;
    if (!DecodeP2MR(address, payout)) return false;
    script.reset(new CReserveScript());
    script->reserveScript = payout;
    return true;
}

void PushSoftforks(UniValue& softforks, const CBlockIndex* tip)
{
    if (P2MRScheduled()) {
        const auto addDeployment = [&](const char* id, int64_t height) {
            UniValue entry(UniValue::VOBJ), reject(UniValue::VOBJ);
            entry.pushKV("id", id);
            entry.pushKV("height", height);
            reject.pushKV("status", tip->nHeight >= height);
            entry.pushKV("reject", reject);
            softforks.push_back(entry);
        };
        addDeployment("p2mr", P2MRHeight());
        if (PSTBHeight() > 0) {
            addDeployment("pstbcommit", PSTBCommitHeight());
            addDeployment("pstb", PSTBHeight());
        }
    }
}

bool RawP2MROutput(const std::string& name, const UniValue& amount, CMutableTransaction& tx)
{
    CScript scriptPubKey;
    if (!DecodeP2MR(name, scriptPubKey)) return false;
    {
        LOCK(cs_main);
        if (chainActive.Height() < P2MRHeight())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "P2MR is not active yet");
    }
    // Only P2MR outputs can repeat a P2MR script.
    for (const CTxOut& out : tx.vout)
        if (out.scriptPubKey == scriptPubKey)
            throw JSONRPCError(RPC_INVALID_PARAMETER, std::string("Invalid parameter, duplicated address: ") + name);
    tx.vout.push_back(CTxOut(AmountFromValue(amount), scriptPubKey));
    return true;
}

} // namespace dipchain
