// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// DIP-PSTB CPFP: the createpstbcpfp wallet RPC. Built with
// --enable-dip-regtest only.

#include "coins.h"
#include "core_io.h"
#include "dogecoin-fees.h"
#include "policy/policy.h"
#include "pstbpackage.h"
#include "rpc/server.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"
#include "wallet/lkmswallet.h"
#include "wallet/pstbwallet.h"
#include "wallet/wallet.h"

#include "dip.h"

#include <univalue.h>

bool EnsureWalletIsAvailable(bool avoidException);
void EnsureWalletIsUnlocked();
std::string HelpRequiringPassphrase();

namespace dipwallet {
namespace {
// A sweep of this plan: its inputs, then the commitment with body C || P.
bool SweepOfPlan(const PSTBPlanInfo& plan, const CTransaction& tx)
{
    if (tx.vin.size() != plan.inputs.size() + 1 || tx.vout.size() != 1 ||
        tx.vout[0].scriptPubKey != CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end()))
        return false;
    for (size_t i = 0; i < plan.inputs.size(); ++i)
        if (tx.vin[i].prevout != plan.inputs[i]) return false;
    const std::vector<Bytes>& stack = tx.vin.back().scriptWitness.stack;
    return stack.size() == 3 && stack[1].size() == 80 && std::equal(plan.id.begin(), plan.id.end(), stack[1].begin());
}

// The virtual size of `child` once its P2MR input is signed by `entry`
// (policy B): the stateful signature size at the deepest position if a
// stateful position is left, else the stateless one. Never smaller than
// the signed size.
int64_t EstimateChildSize(const CMutableTransaction& child, const Entry& entry)
{
    CMutableTransaction dummy(child);
    std::vector<Bytes> stack{Bytes()};
    for (const Clause& c : entry.clauses) {
        // SHRINCS: stateful at depth 8 = 531 + 1 + 16 * 8 bytes, stateless 5777 bytes.
        size_t sig = c.suite == dipsign::SUITE_SHRINCS && entry.UsesStateful() && StatefulRemaining(entry) > 0 ? 660 : 5777;
        Bytes item(1 + c.pub.size() + sig, 0);
        stack.push_back(item);
    }
    stack.push_back(entry.Body());
    stack.push_back(Bytes{0xd3});
    dummy.vin[0].scriptWitness.stack = stack;
    return GetVirtualTransactionSize(CTransaction(dummy));
}

// The standalone fee floor of a transaction of `size` with these outputs.
CAmount StandaloneFloor(const CTransaction& tx, int64_t size)
{
    CAmount floor = ::minRelayTxFeeRate.GetFee(size) + GetDogecoinDustFee(tx.vout, nDustLimit);
    const CAmount dynamic = mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000).GetFee(size);
    return std::max(floor, dynamic);
}

UniValue createpstbcpfp(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "createpstbcpfp \"sweep_hex\" vout child_fee_koinu ( options )\n"
            "\nSign a child that pays for a PSTB sweep (child pays for parent, CPFP). The child spends\n"
            "the sweep output `vout`, which pays to a P2MR key of this wallet, and returns it to the same\n"
            "address minus the child fee. The sweep does not need to be in the mempool. Nothing is\n"
            "broadcast: send both with submitpackage [sweep_hex, hex], or only the child with\n"
            "sendrawtransaction if the sweep is already in the mempool.\n"
            "A stateful migration key uses one more SHRINCS position (reserved before signing); when no\n"
            "stateful position is left the key signs statelessly.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. sweep_hex        (string, required) the signed sweep, for example from pstbrelease\n"
            "2. vout             (numeric, required) the sweep output to spend (a sweep has one output: 0)\n"
            "3. child_fee_koinu  (numeric, required) the child fee in koinu, an integer. 0 only with fee_rate\n"
            "4. options          (object, optional)\n"
            "   \"fee_rate\": n       target fee rate of the package in DOGE/kB. The child pays\n"
            "                       ceil(fee_rate * (sweep size + child size) / 1000) - sweep fee,\n"
            "                       and at least its own minimum fee. child_fee_koinu must be 0.\n"
            "   \"max_fee\": n        refuse a child fee above this, in DOGE\n"
            "   \"allow_high_fee\": bool, default false. Allow a child or package fee above -maxtxfee.\n"
            "                       The max_fee of a migration group still applies.\n"
            "\nResult:\n"
            "{ \"hex\", \"txid\", \"parent_txid\",\n"
            "  \"package\": [sweep_hex, child_hex],  the argument for submitpackage\n"
            "  \"child_fee_koinu\", \"package_fee_koinu\", \"package_vsize\", \"package_koinu_per_kvb\",\n"
            "  \"parent_fee\", \"child_fee\", \"package_fee\" (DOGE), \"package_size\" (vbytes),\n"
            "  \"package_feerate\" (DOGE/kB), \"required_fee\" (DOGE, the node's package fee floor),\n"
            "  \"total_migration_cost\" (DOGE: the sweep fee, which is the commitment value plus any legacy\n"
            "                          value the sweep leaves out, plus the child fee),\n"
            "  \"node_accepts\" (bool: this node would accept the package now), \"node_reason\",\n"
            "  \"submit\" (how to send it) }\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();

    CMutableTransaction mtx;
    if (!request.params[0].isStr() || !DecodeHexTx(mtx, request.params[0].get_str()))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    const CTransactionRef parent = MakeTransactionRef(std::move(mtx));
    const uint256 parentHash = parent->GetHash();
    if (!request.params[1].isNum() || request.params[1].get_int() < 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must be a non-negative integer");
    const uint32_t vout = request.params[1].get_int();
    if (!request.params[2].isNum())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "child_fee_koinu must be an integer number of koinu");
    CAmount fee = request.params[2].get_int64();
    CAmount feeRate = 0, maxFee = 0;
    bool allowHighFee = false;
    if (request.params.size() > 3 && !request.params[3].isNull()) {
        const UniValue& o = request.params[3].get_obj();
        for (const std::string& k : o.getKeys())
            if (k != "fee_rate" && k != "max_fee" && k != "allow_high_fee")
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
        if (!find_value(o, "fee_rate").isNull()) feeRate = AmountFromValue(find_value(o, "fee_rate"));
        if (!find_value(o, "max_fee").isNull()) maxFee = AmountFromValue(find_value(o, "max_fee"));
        allowHighFee = find_value(o, "allow_high_fee").isTrue();
    }
    if (feeRate > 0 ? fee != 0 : fee <= 0)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Give a positive child_fee_koinu, or 0 with a positive fee_rate");
    if (!MoneyRange(fee))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "child_fee_koinu out of range");

    if (PSTBPhaseAt(chainActive.Height() + 1) != PSTBPhase::MANDATORY)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "PSTB is not active for the next block");
    if (!IsPSTBSweepShape(*parent) || vout >= parent->vout.size())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a signed PSTB sweep and a valid output index");

    // The sweep: in the mempool already, or every input confirmed and unspent,
    // the commitment mature for the next block and every check but the fee.
    const bool parentInPool = mempool.exists(parentHash);
    CCoinsViewCache tipView(pcoinsTip);
    if (!parentInPool) {
        if (!tipView.HaveInputs(*parent))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The sweep inputs are not all confirmed and unspent");
        std::string reason;
        if (!PrecheckPSTBPackageParent(mempool, parent, reason))
            throw JSONRPCError(RPC_VERIFY_REJECTED, "The sweep is not valid for the next block: " + reason);
    }
    CAmount parentFee = 0;
    int64_t parentSize = 0;
    {
        LOCK(mempool.cs);
        auto it = mempool.mapTx.find(parentHash);
        if (it != mempool.mapTx.end()) {
            parentFee = it->GetFee();
            parentSize = it->GetTxSize();
        } else {
            // The actual input values, as the node computes the fee.
            parentFee = tipView.GetValueIn(*parent) - parent->GetValueOut();
            parentSize = GetVirtualTransactionSize(GetTransactionWeight(*parent),
                                                   GetTransactionSigOpCost(*parent, tipView, STANDARD_SCRIPT_VERIFY_FLAGS));
        }
    }
    if (!MoneyRange(parentFee))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The sweep fee is out of range");

    // The output must be a P2MR key of this wallet that may be spent.
    const CTxOut& prev = parent->vout[vout];
    if (!dip::IsRoot(prev.scriptPubKey))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Select a P2MR output");
    uint256 root;
    std::copy(prev.scriptPubKey.begin() + 2, prev.scriptPubKey.end(), root.begin());
    Entry entry;
    if (!LoadEntry(root, entry))
        throw JSONRPCError(RPC_WALLET_ERROR, "The selected output is not owned by this wallet");
    const COutPoint spend(parentHash, vout);
    if (pwalletMain->IsLockedCoin(parentHash, vout) || lkmswallet::IsMigrationLocked(spend))
        throw JSONRPCError(RPC_WALLET_ERROR, "The selected output is locked");
    const std::string rule = CheckOutput(prev.scriptPubKey);
    if (!rule.empty())
        throw JSONRPCError(RPC_WALLET_ERROR, rule);

    CMutableTransaction child;
    child.nVersion = 2;
    child.vin.push_back(CTxIn(spend, CScript(), 0xfffffffd));
    child.vout.push_back(CTxOut(prev.nValue, prev.scriptPubKey));

    // Fee and size before any signature position is used.
    const int64_t estimate = EstimateChildSize(child, entry);
    if (feeRate > 0) {
        // ceil(fee_rate * (ps + cs) / 1000), minus what the sweep pays.
        const int64_t size = parentSize + estimate;
        const CAmount required = (feeRate * size + 999) / 1000;
        fee = std::max<CAmount>(required - parentFee, 0);
    }
    child.vout[0].nValue = prev.nValue - fee;
    fee = std::max(fee, StandaloneFloor(CTransaction(child), estimate));
    if (fee >= prev.nValue)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The child fee consumes the selected output");
    child.vout[0].nValue = prev.nValue - fee;
    if (child.vout[0].IsDust(nDustLimit))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The child change would be dust");
    if (maxFee > 0 && fee > maxFee)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The child fee %s DOGE is higher than max_fee (%s DOGE)",
                                                       FormatMoney(fee), FormatMoney(maxFee)));
    if (!allowHighFee && maxTxFee > 0 && fee > maxTxFee)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The child fee %s DOGE is higher than -maxtxfee (%s DOGE). "
                                                       "Use allow_high_fee to override.", FormatMoney(fee), FormatMoney(maxTxFee)));
    // The package fee is the migration cost: keep it within -maxtxfee and
    // the max_fee of the plan's migration group.
    CAmount limit = !allowHighFee && maxTxFee > 0 ? maxTxFee : MAX_MONEY;
    for (const PSTBPlanInfo& plan : LoadPSTBPlans())
        if (SweepOfPlan(plan, *parent))
            limit = std::min(limit, lkmswallet::PlanMaxFee(plan.id, allowHighFee));
    if (parentFee + fee > limit)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The package fee %s DOGE is higher than the maximum fee (%s DOGE)",
                                                       FormatMoney(parentFee + fee), FormatMoney(limit)));
    // The package must reach the node's package floor with the estimated size.
    {
        CAmount packageFee = 0, required = 0;
        const CFeeRate dynamic = mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
        if (!parentInPool &&
            CheckPSTBPackageFee(parentFee, fee, parentSize, estimate, GetDogecoinDustFee(parent->vout, nDustLimit),
                                GetDogecoinDustFee(child.vout, nDustLimit), ::minRelayTxFeeRate, dynamic,
                                packageFee, required) != PSTBFeeResult::OK)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("The package fee is too low: the child must pay at least %s DOGE",
                                                                FormatMoney(required - parentFee)));
    }

    // Sign. A stateful position is reserved and saved first (SignClause).
    CCoinsView dummy;
    CCoinsViewCache view(&dummy);
    view.ModifyNewCoins(parentHash, false)->FromTx(*parent, MEMPOOL_HEIGHT);
    std::string error;
    if (!SignP2MRInput(child, view, 0, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    const CTransactionRef childTx = MakeTransactionRef(child);
    const int64_t childSize = GetVirtualTransactionSize(*childTx);

    // Check with this node's own rules (nothing is added or sent).
    PSTBPackageResult res;
    const bool accepts = AcceptPSTBPackage(mempool, parent, childTx, res, allowHighFee ? 0 : maxTxFee, CFeeRate(0), true);
    const int64_t packageSize = parentSize + (res.childSize ? int64_t(res.childSize) : childSize);
    const CAmount packageFee = parentFee + fee;
    const std::string childHex = EncodeHexTx(child);

    UniValue out(UniValue::VOBJ);
    out.pushKV("hex", childHex);
    out.pushKV("txid", childTx->GetHash().GetHex());
    out.pushKV("parent_txid", parentHash.GetHex());
    UniValue pkg(UniValue::VARR);
    pkg.push_back(request.params[0].get_str());
    pkg.push_back(childHex);
    out.pushKV("package", pkg);
    out.pushKV("child_fee_koinu", fee);
    out.pushKV("package_fee_koinu", packageFee);
    out.pushKV("package_vsize", packageSize);
    out.pushKV("package_koinu_per_kvb", double(packageFee) * 1000 / double(packageSize));
    out.pushKV("parent_fee", ValueFromAmount(parentFee));
    out.pushKV("child_fee", ValueFromAmount(fee));
    out.pushKV("package_fee", ValueFromAmount(packageFee));
    out.pushKV("package_size", packageSize);
    out.pushKV("package_feerate", ValueFromAmount(packageFee * 1000 / packageSize));
    if (res.requiredFee > 0)
        out.pushKV("required_fee", ValueFromAmount(res.requiredFee));
    out.pushKV("total_migration_cost", ValueFromAmount(packageFee));
    out.pushKV("node_accepts", accepts);
    if (!accepts)
        out.pushKV("node_reason", res.reason);
    out.pushKV("submit", parentInPool ? "sendrawtransaction with hex (the sweep is in the mempool), or submitpackage with package"
                                      : "submitpackage with package");
    return out;
}


const CRPCCommand commands[] = {
    {"wallet", "createpstbcpfp", &createpstbcpfp, false, {"sweep_hex", "vout", "child_fee_koinu", "options"}},
};
} // namespace

void RegisterPSTBCPFPRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
}
} // namespace dipwallet
