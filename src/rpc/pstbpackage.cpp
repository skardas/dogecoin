// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// DIP-PSTB CPFP: the submitpackage RPC. Built with --enable-dip-regtest only.

#include "core_io.h"
#include "net.h"
#include "policy/policy.h"
#include "pstbpackage.h"
#include "rpc/server.h"
#include "txmempool.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <univalue.h>

namespace {
struct Entry {
    bool here = false;
    CAmount fee = 0;
    unsigned int size = 0;
};

Entry FromMempool(const CTransaction& tx)
{
    Entry e;
    LOCK(mempool.cs);
    auto it = mempool.mapTx.find(tx.GetHash());
    if (it != mempool.mapTx.end()) {
        e.here = true;
        e.fee = it->GetFee();
        e.size = it->GetTxSize();
    }
    return e;
}

UniValue TxResult(const CTransaction& tx, unsigned int size, CAmount fee, bool known, const std::string& error)
{
    UniValue r(UniValue::VOBJ);
    r.pushKV("txid", tx.GetHash().GetHex());
    r.pushKV("wtxid", tx.GetWitnessHash().GetHex());
    r.pushKV("vsize", size ? int64_t(size) : GetVirtualTransactionSize(tx));
    if (size) {
        UniValue fees(UniValue::VOBJ);
        fees.pushKV("base", ValueFromAmount(fee));
        r.pushKV("fees", fees);
    }
    r.pushKV("already_known", known);
    if (!error.empty())
        r.pushKV("error", error);
    return r;
}

CAmount BurnAmount(const CTransaction& tx)
{
    CAmount burn = 0;
    for (const CTxOut& out : tx.vout)
        if (out.scriptPubKey.IsUnspendable())
            burn += out.nValue;
    return burn;
}
} // namespace

UniValue submitpackage(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "submitpackage [\"parent_hex\",\"child_hex\"] ( maxfeerate maxburnamount )\n"
            "\nSubmit a DIP-PSTB sweep and one child together (child pays for parent, CPFP).\n"
            "The sweep may pay less than the minimum relay fee if the two together pay it.\n"
            "Both enter the mempool, or neither. Other packages are not accepted.\n"
            "\nRules:\n"
            "- The parent is a PSTB sweep that spends only confirmed coins. It passes every check except the fee floor.\n"
            "- The child has exactly one input: output 0 of the parent. It pays at least its own fee floor.\n"
            "- The package fee is at least max(minimum relay fee for both sizes + dust fees, mempool minimum fee for both sizes).\n"
            "- If the parent is already in the mempool or confirmed, the child is checked as a normal transaction.\n"
            "- A transaction never replaces another one here. -maxtxfee limits the package fee.\n"
            "\nArguments:\n"
            "1. package          (array, required) the raw parent and child, hex-encoded, in this order\n"
            "2. maxfeerate       (numeric, optional, default=0.10) reject a package fee rate above this, in " + CURRENCY_UNIT + "/kB. 0: no limit\n"
            "3. maxburnamount    (numeric, optional, default=0) reject unspendable outputs worth more than this, in " + CURRENCY_UNIT + "\n"
            "\nResult:\n"
            "{\n"
            "  \"package_msg\": \"str\",      (string) \"success\" or the reason of the failure\n"
            "  \"accepted\": true|false,    (boolean) both transactions are in the mempool (or the parent is confirmed)\n"
            "  \"package\": {\n"
            "    \"parent_txid\", \"child_txid\",\n"
            "    \"parent_fee\", \"child_fee\", \"package_fee\",   (numeric) in " + CURRENCY_UNIT + "\n"
            "    \"package_size\",                              (numeric) policy size of both, in vbytes\n"
            "    \"package_feerate\",                           (numeric) in " + CURRENCY_UNIT + "/kB\n"
            "    \"required_fee\"                               (numeric) the fee the package must pay, in " + CURRENCY_UNIT + "\n"
            "  },\n"
            "  \"tx-results\": { \"wtxid\": { \"txid\", \"wtxid\", \"vsize\", \"fees\": { \"base\" }, \"already_known\", \"error\" (on failure) } },\n"
            "  \"replaced-transactions\": []  (array) always empty\n"
            "}\n"
            "\nReasons: package-not-pstb-pair, package-topology, package-duplicate, package-too-large,\n"
            "package-fee-too-low, package-conflict, package-mempool-full, parent-invalid:<reason>,\n"
            "child-invalid:<reason>, missing-inputs, max-fee-exceeded, max-burn-exceeded.\n"
            "\nExamples:\n"
            + HelpExampleCli("submitpackage", "'[\"sweephex\",\"childhex\"]'")
            + HelpExampleRpc("submitpackage", "[\"sweephex\",\"childhex\"]")
        );

    if (!request.params[0].isArray())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "package must be an array of hex strings");
    const UniValue& raw = request.params[0].get_array();
    if (raw.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "package is empty");
    std::vector<CTransactionRef> txs;
    for (size_t i = 0; i < raw.size(); ++i) {
        if (!raw[i].isStr())
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("package entry %u is not a hex string", i));
        CMutableTransaction mtx;
        if (!DecodeHexTx(mtx, raw[i].get_str()))
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("TX decode failed at index %u", i));
        txs.push_back(MakeTransactionRef(std::move(mtx)));
    }
    CFeeRate maxFeeRate(COIN / 10);
    if (request.params.size() > 1 && !request.params[1].isNull()) {
        if (!request.params[1].isNum() && !request.params[1].isStr())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "maxfeerate must be a number");
        maxFeeRate = CFeeRate(AmountFromValue(request.params[1]));
    }
    CAmount maxBurn = 0;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        if (!request.params[2].isNum() && !request.params[2].isStr())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "maxburnamount must be a number");
        maxBurn = AmountFromValue(request.params[2]);
    }

    UniValue result(UniValue::VOBJ);
    UniValue txResults(UniValue::VOBJ);
    if (txs.size() != 2) {
        result.pushKV("package_msg", "package-not-pstb-pair");
        result.pushKV("accepted", false);
        result.pushKV("tx-results", txResults);
        result.pushKV("replaced-transactions", UniValue(UniValue::VARR));
        return result;
    }
    const CTransactionRef& parent = txs[0];
    const CTransactionRef& child = txs[1];

    LOCK(cs_main);
    PSTBPackageResult res;
    bool ok = false;
    if (BurnAmount(*parent) > maxBurn || BurnAmount(*child) > maxBurn)
        res.reason = "max-burn-exceeded";
    else
        ok = AcceptPSTBPackage(mempool, parent, child, res, maxTxFee, maxFeeRate);
    Entry p = FromMempool(*parent), c = FromMempool(*child);
    const bool accepted = ok && (p.here || res.parentConfirmed) && c.here;
    if (accepted && g_connman) {
        // Announce both; peers filter the sweep by the package fee rate.
        for (const CTransactionRef& tx : txs) {
            if (!mempool.exists(tx->GetHash()))
                continue;
            CInv inv(MSG_TX, tx->GetHash());
            g_connman->ForEachNode([&inv](CNode* pnode) { pnode->PushInventory(inv); });
        }
    }
    if (!p.here && res.parentSize) {
        p.fee = res.parentFee;
        p.size = res.parentSize;
    }
    if (!c.here && res.childSize) {
        c.fee = res.childFee;
        c.size = res.childSize;
    }

    const std::string failure = accepted ? "" : res.reason;
    const std::string parentError = p.here || res.parentConfirmed ? "" : (!res.parentError.empty() ? res.parentError : failure);
    const std::string childError = c.here ? "" : (!res.childError.empty() ? res.childError : failure);
    txResults.pushKV(parent->GetWitnessHash().GetHex(),
                     TxResult(*parent, p.size, p.fee, res.parentKnown || res.parentConfirmed, parentError));
    txResults.pushKV(child->GetWitnessHash().GetHex(), TxResult(*child, c.size, c.fee, res.childKnown, childError));

    UniValue pkg(UniValue::VOBJ);
    pkg.pushKV("parent_txid", parent->GetHash().GetHex());
    pkg.pushKV("child_txid", child->GetHash().GetHex());
    if (p.size && c.size) {
        const int64_t size = int64_t(p.size) + c.size;
        const CAmount fee = p.fee + c.fee;
        pkg.pushKV("parent_fee", ValueFromAmount(p.fee));
        pkg.pushKV("child_fee", ValueFromAmount(c.fee));
        pkg.pushKV("package_fee", ValueFromAmount(fee));
        pkg.pushKV("package_size", size);
        pkg.pushKV("package_feerate", ValueFromAmount(fee * 1000 / size));
    }
    if (res.requiredFee > 0)
        pkg.pushKV("required_fee", ValueFromAmount(res.requiredFee));

    result.pushKV("package_msg", accepted ? "success" : (res.reason.empty() ? "transaction failed" : res.reason));
    result.pushKV("accepted", accepted);
    result.pushKV("package", pkg);
    result.pushKV("tx-results", txResults);
    result.pushKV("replaced-transactions", UniValue(UniValue::VARR));
    return result;
}

static const CRPCCommand commands[] =
{ //  category              name                      actor (function)         okSafeMode
  //  --------------------- ------------------------  -----------------------  ----------
    { "rawtransactions",    "submitpackage",          &submitpackage,          false, {"package","maxfeerate","maxburnamount"} },
};

void RegisterPSTBPackageRPCCommands(CRPCTable &t)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
