// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// DIP-PSTB v3 wallet: the signed approval template, the commitment, the release and
// the optional refund. Validation stays in pstb.h; this file only signs.
#include "base58.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "core_io.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/sign.h"
#include "util.h"
#include "utilstrencodings.h"
#include "txmempool.h"
#include "validation.h"
#include "wallet/db.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"
#include "wallet/pstbwallet.h"
#include "wallet/wallet.h"

#include <memory>
#include <set>

#include "dip.h"

#include <univalue.h>

bool EnsureWalletIsAvailable(bool avoidException);
void EnsureWalletIsUnlocked();
std::string HelpRequiringPassphrase();

namespace dipwallet {
namespace {
typedef std::vector<unsigned char> Bytes;
const char RECORD[] = "dippstb";

// The plan holds the unsigned legacy inputs (in t0), the keys' roots and the
// commitment body. v3 signs the legacy inputs at release, not before.
struct Plan {
    int32_t version = 3; // v3 approval template
    CMutableTransaction t0;
    uint256 migrationRoot;
    uint256 refundRoot; // null for a plan without refund
    int64_t amount = 0;
    Bytes body;

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(t0);
        READWRITE(migrationRoot);
        READWRITE(refundRoot);
        READWRITE(amount);
        READWRITE(body);
    }
    uint256 Root() const { return dip::Leaf(0xd6, body); }
    uint256 C() const
    {
        uint256 c;
        std::copy(body.begin() + 8, body.begin() + 40, c.begin());
        return c;
    }
};

class PlanDB : public CDB
{
public:
    PlanDB() : CDB(pwalletMain->strWalletFile, "r+", true) {}
    bool Put(const Plan& p) { return Write(std::make_pair(std::string(RECORD), p.C()), p); }
    bool Get(const uint256& c, Plan& p) { return Read(std::make_pair(std::string(RECORD), c), p); }
    std::vector<Plan> All()
    {
        std::vector<Plan> out;
        Dbc* cursor = GetCursor();
        if (!cursor) return out;
        while (true) {
            CDataStream key(SER_DISK, CLIENT_VERSION), value(SER_DISK, CLIENT_VERSION);
            if (ReadAtCursor(cursor, key, value) != 0) break;
            std::string type;
            key >> type;
            if (type != RECORD) continue;
            Plan p;
            value >> p;
            if (p.version == 3) out.push_back(p); // skip plans of other PSTB versions
        }
        cursor->close();
        return out;
    }
};

// Lock the unspent template inputs of stored plans again after a restart.
void RelockPSTB()
{
    LOCK2(cs_main, pwalletMain->cs_wallet);
    std::vector<Plan> plans;
    {
        PlanDB db;
        plans = db.All();
    }
    for (const Plan& plan : plans) {
        for (const CTxIn& txin : plan.t0.vin) {
            const CCoins* coins = pcoinsTip->AccessCoins(txin.prevout.hash);
            if (coins && coins->IsAvailable(txin.prevout.n)) pwalletMain->LockCoin(txin.prevout);
        }
    }
}

COutPoint ParseOutpoint(const UniValue& v)
{
    if (v.isStr()) {
        const std::string s = v.get_str();
        const size_t colon = s.find(':');
        int32_t n;
        if (colon == std::string::npos || !ParseInt32(s.substr(colon + 1), &n) || n < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected \"txid:vout\"");
        return COutPoint(ParseHashV(s.substr(0, colon), "txid"), n);
    }
    const UniValue& o = v.get_obj();
    const int n = find_value(o, "vout").get_int();
    if (n < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid vout");
    return COutPoint(ParseHashO(o, "txid"), n);
}

CScript ParseDestination(const std::string& name)
{
    CScript script;
    if (DecodeAddress(name, script)) return script;
    CBitcoinAddress address(name);
    if (!address.IsValid()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address: " + name);
    script = GetScriptForDestination(address.Get());
    if (dip::Legacy(script)) throw JSONRPCError(RPC_INVALID_PARAMETER, "PSTB sweeps reject new P2PKH outputs: " + name);
    return script;
}

Plan LoadPlan(const uint256& c)
{
    Plan plan;
    PlanDB db;
    if (!db.Get(c, plan) || plan.version != 3) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown PSTB plan");
    return plan;
}

uint256 ParsePlanId(const UniValue& v)
{
    const Bytes raw = ParseHexV(v, "plan");
    if (raw.size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, "plan must be 32 bytes");
    uint256 c;
    std::copy(raw.begin(), raw.end(), c.begin());
    return c;
}

PSTBPlanInfo Info(const Plan& plan)
{
    AssertLockHeld(cs_main);
    PSTBPlanInfo info;
    info.id = plan.C();
    info.root = plan.Root();
    info.amount = plan.amount;
    info.refund = !plan.refundRoot.IsNull();
    info.locktime = plan.t0.nLockTime;
    for (const CTxIn& txin : plan.t0.vin) {
        info.inputs.push_back(txin.prevout);
        // Inputs may be spent already; take the value from the wallet.
        auto it = pwalletMain->mapWallet.find(txin.prevout.hash);
        if (it != pwalletMain->mapWallet.end() && txin.prevout.n < it->second.tx->vout.size())
            info.inputTotal += it->second.tx->vout[txin.prevout.n].nValue;
    }
    return info;
}

// The commitment must be the exact funded output of this plan.
CTxOut Commitment(const Plan& plan, const COutPoint& p)
{
    AssertLockHeld(cs_main);
    const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
    if (!coins || !coins->IsAvailable(p.n)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Commitment is not a confirmed unspent output");
    const CTxOut& out = coins->vout[p.n];
    const uint256 root = plan.Root();
    if (!dip::IsRoot(out.scriptPubKey) || !dip::Match(root, &out.scriptPubKey[2]))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output does not pay this plan's commitment");
    return out;
}

bool Ready(const CMutableTransaction& tx)
{
    AssertLockHeld(cs_main);
    const CTransaction final_tx(tx);
    CCoinsViewCache view(pcoinsTip);
    int64_t budget = 0;
    const int next = chainActive.Height() + 1;
    // Report whether this node would accept the transaction in the next block.
    bool ready = PSTBPhaseAt(next) != PSTBPhase::INACTIVE && view.HaveInputs(final_tx) &&
        dip::Check(final_tx, view, next, budget, true, false);
    if (ready) {
        LOCK(mempool.cs);
        ready = CheckFinalTx(final_tx) && CheckSequenceLocks(final_tx, STANDARD_LOCKTIME_VERIFY_FLAGS);
    }
    return ready;
}

UniValue Signed(const CMutableTransaction& tx, bool ready)
{
    UniValue out(UniValue::VOBJ);
    out.pushKV("hex", EncodeHexTx(tx));
    out.pushKV("txid", tx.GetHash().GetHex());
    out.pushKV("ready", ready);
    return out;
}

} // namespace

std::vector<PSTBPlanInfo> ListPSTBPlans()
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    std::vector<Plan> plans;
    {
        PlanDB db;
        plans = db.All();
    }
    std::vector<PSTBPlanInfo> out;
    for (const Plan& plan : plans) out.push_back(Info(plan));
    return out;
}

PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, CAmount amount, bool refund, bool stateful)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    if (PSTBPhaseAt(chainActive.Height() + 1) == PSTBPhase::INACTIVE || PSTBHeight() <= 0)
        throw JSONRPCError(RPC_MISC_ERROR, "PSTB commitments are not protected yet on this chain");
    const int64_t hs = PSTBHeight();
    if (amount <= 0 || !MoneyRange(amount)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Commitment must be positive");

    CMutableTransaction t0;
    t0.nVersion = 2;
    t0.nLockTime = hs - 1;
    std::vector<CTxOut> spent;
    std::vector<uint32_t> heights;
    std::vector<Bytes> pubs;
    std::set<COutPoint> seen;
    for (const COutPoint& p : inputs) {
        if (!seen.insert(p).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Duplicate input " + p.ToString());
        const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
        if (!coins || !coins->IsAvailable(p.n) || !coins->nHeight)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Input is not a confirmed unspent coin: " + p.ToString());
        const CTxOut& out = coins->vout[p.n];
        if (!dip::Legacy(out.scriptPubKey)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Input is not exact P2PKH: " + p.ToString());
        CKey key;
        const CKeyID id(uint160(Bytes(out.scriptPubKey.begin() + 3, out.scriptPubKey.begin() + 23)));
        if (!pwalletMain->GetKey(id, key)) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet cannot sign input " + p.ToString());
        const CPubKey pub = key.GetPubKey();
        t0.vin.push_back(CTxIn(p, CScript(), 0xfffffffe));
        spent.push_back(out);
        heights.push_back(coins->nHeight);
        pubs.push_back(Bytes(pub.begin(), pub.end()));
    }
    if (t0.vin.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "No inputs");
    Entry migration, refundKey;
    std::string error;
    if (!NewEntry("B", "pstb-migration", stateful, migration, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    Plan plan;
    plan.migrationRoot = migration.Root();
    plan.amount = amount;
    const uint256 genesis = Params().GetConsensus(0).hashGenesisBlock;
    dip::Buffer manifest;
    manifest << genesis << plan.migrationRoot << amount << uint32_t(DipDelay());
    WriteCompactSize(manifest, t0.vin.size());
    for (size_t i = 0; i < t0.vin.size(); ++i)
        manifest << t0.vin[i].prevout << heights[i] << spent[i] << pubs[i];
    uint256 m = dip::Hash256(manifest, "DogePQ/PSTB/v3/Authorization");
    if (refund) {
        if (!NewEntry("B", "pstb-refund", false, refundKey, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
        plan.refundRoot = refundKey.Root();
        dip::Buffer b;
        b << m << plan.refundRoot;
        m = dip::Hash256(b, "DogePQ/PSTB/v3/RefundPlan");
    }
    // No legacy signature yet: each one covers the commitment outpoint, so
    // the wallet signs at release, after the commitment is funded.
    dip::Buffer record;
    record << m;
    const uint256 c = dip::Hash256(record, "DogePQ/PSTB/v3/Record");
    plan.body = {'P', 'S', 'T', 'B', 0, 0, 0, 0};
    WriteLE32(&plan.body[4], DipDelay());
    plan.body.insert(plan.body.end(), c.begin(), c.end());
    if (refund) plan.body.insert(plan.body.end(), plan.refundRoot.begin(), plan.refundRoot.end());
    plan.t0 = t0;
    {
        PlanDB db;
        if (!db.Put(plan)) throw JSONRPCError(RPC_WALLET_ERROR, "Could not write wallet.dat");
    }
    for (const CTxIn& txin : t0.vin) pwalletMain->LockCoin(txin.prevout);

    return Info(plan);
}

CMutableTransaction ReleasePSTB(const uint256& id, const COutPoint& p,
                                const std::vector<std::pair<CScript, CAmount> >& outputs, CAmount& fee, bool& ready)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    const CTxOut funding = Commitment(plan, p);
    if (funding.nValue != plan.amount) throw JSONRPCError(RPC_INVALID_PARAMETER, "Commitment value differs from the plan");
    Entry migration;
    if (!LoadEntry(plan.migrationRoot, migration)) throw JSONRPCError(RPC_WALLET_ERROR, "Migration key missing from wallet.dat");

    CMutableTransaction tx = plan.t0;
    tx.vin.push_back(CTxIn(p, CScript(), DipDelay()));
    CCoinsViewCache view(pcoinsTip);
    CAmount in = 0, outTotal = 0;
    for (const CTxIn& txin : tx.vin) {
        if (!view.HaveCoins(txin.prevout.hash) || !view.AccessCoins(txin.prevout.hash)->IsAvailable(txin.prevout.n))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Input already spent: " + txin.prevout.ToString());
        in += view.GetOutputFor(txin).nValue;
    }
    // v3: the payments are chosen now.
    for (const auto& o : outputs) {
        if (o.second <= 0 || !MoneyRange(o.second)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid output amount");
        if (dip::Legacy(o.first)) throw JSONRPCError(RPC_INVALID_PARAMETER, "PSTB sweeps reject new P2PKH outputs");
        if (o.first.IsUnspendable()) throw JSONRPCError(RPC_INVALID_PARAMETER, "PSTB sweeps take no data outputs");
        tx.vout.push_back(CTxOut(o.second, o.first));
        outTotal += o.second;
    }
    if (outputs.empty() || outTotal > in) throw JSONRPCError(RPC_INVALID_PARAMETER, "Outputs exceed inputs plus commitment");
    fee = in - outTotal;
    // Sign every legacy input with SIGHASH_NONE (no ANYONECANPAY). The
    // signature covers all input outpoints, also the commitment, so nobody
    // can reuse it with another commitment or another migration key.
    for (unsigned i = 0; i + 1 < tx.vin.size(); ++i) {
        const CTxOut spent = view.GetOutputFor(tx.vin[i]);
        if (!SignSignature(*pwalletMain, spent.scriptPubKey, tx, i, spent.nValue, SIGHASH_NONE))
            throw JSONRPCError(RPC_WALLET_ERROR, "Legacy signature failed for input " + std::to_string(i));
        Bytes pk;
        if (!dip::pstb::LegacyKey(tx.vin[i].scriptSig, pk))
            throw JSONRPCError(RPC_WALLET_ERROR, "Legacy signature does not have the PSTB form");
    }
    dip::Buffer release;
    release << Params().GetConsensus(0).hashGenesisBlock << CTransaction(tx).GetHash();
    WriteCompactSize(release, tx.vin.size());
    for (const CTxIn& txin : tx.vin) release << view.GetOutputFor(txin);
    release << plan.Root();
    Bytes sig;
    std::string error;
    if (!SignClause(migration, 0, dip::Hash256(release, "DogePQ/PSTB/v3/Release"), sig, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    tx.vin.back().scriptWitness.stack = {migration.clauses[0].pub, sig, plan.body, Bytes{0xd7}};
    ready = Ready(tx);
    return tx;
}

CMutableTransaction RefundPSTB(const uint256& id, const COutPoint& p, CAmount fee, bool& ready)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    if (plan.refundRoot.IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "This plan has no refund key");
    const CTxOut funding = Commitment(plan, p);
    if (fee < 0 || fee >= funding.nValue) throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee must leave a positive refund");
    Entry refundKey;
    if (!LoadEntry(plan.refundRoot, refundKey)) throw JSONRPCError(RPC_WALLET_ERROR, "Refund key missing from wallet.dat");

    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(p, CScript(), RefundDelay()));
    tx.vout.push_back(CTxOut(funding.nValue - fee, CScript() << OP_2 << Bytes(plan.refundRoot.begin(), plan.refundRoot.end())));
    dip::Buffer msg;
    msg << Params().GetConsensus(0).hashGenesisBlock << CTransaction(tx).GetHash() << funding;
    Bytes sig;
    std::string error;
    if (!SignClause(refundKey, 0, dip::Hash256(msg, "DogePQ/PSTB/v3/Refund"), sig, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    tx.vin[0].scriptWitness.stack = {refundKey.clauses[0].pub, sig, plan.body, Bytes{0xd7}};
    ready = Ready(tx);
    return tx;
}

bool FindPSTBFunding(const PSTBPlanInfo& plan, COutPoint& funding, int& height)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const CScript script = plan.Script();
    bool found = false;
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        for (unsigned n = 0; n < wtx.tx->vout.size(); ++n) {
            const CTxOut& out = wtx.tx->vout[n];
            if (out.scriptPubKey != script || out.nValue != plan.amount) continue;
            const CCoins* coins = pcoinsTip->AccessCoins(item.first);
            if (coins && coins->IsAvailable(n)) {
                // A confirmed funding wins over an unconfirmed one.
                if (!found || height == 0) {
                    funding = COutPoint(item.first, n);
                    height = coins->nHeight;
                    found = true;
                }
            } else if (!found && !coins && wtx.InMempool()) {
                funding = COutPoint(item.first, n);
                height = 0;
                found = true;
            }
        }
    }
    return found;
}

namespace {
UniValue pstbprepare(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "pstbprepare [\"txid:vout\",...] commitment ( {\"refund\":bool,\"stateful\":bool} )\n"
            "\nMake a PSTB v3 plan (DIP-PSTBv3) for the wallet's own P2PKH coins.\n"
            "The plan commits to the coins, their public keys and a new migration key. Nothing is\n"
            "signed yet: the legacy keys sign at release and their signatures name the funded\n"
            "commitment. Fund the returned address with exactly `commitment` DOGE (best from P2MR\n"
            "coins), wait N blocks after H_S or the funding, then pstbrelease.\n"
            "The wallet keeps the inputs locked, also across restarts.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. inputs      (array, required) P2PKH coins in signing order\n"
            "2. commitment  (numeric, required) exact commitment value B. The sweep spends it too.\n"
            "3. options     (object, optional)\n"
            "   \"refund\":   bool, default true. Add a wallet refund key (72-byte body).\n"
            "   \"stateful\": bool, default false. Allow a stateful SHRINCS release signature.\n"
            "\nResult: {plan, address, scriptPubKey, amount, locktime, input_total, migration_root, refund_root}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool refund = true, stateful = false;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        const UniValue& o = request.params[2].get_obj();
        if (!find_value(o, "refund").isNull()) refund = find_value(o, "refund").get_bool();
        if (!find_value(o, "stateful").isNull()) stateful = find_value(o, "stateful").get_bool();
    }
    const CAmount amount = AmountFromValue(request.params[1]);
    std::vector<COutPoint> inputs;
    const UniValue& list = request.params[0].get_array();
    for (size_t i = 0; i < list.size(); ++i) inputs.push_back(ParseOutpoint(list[i]));
    const PSTBPlanInfo info = PreparePSTB(inputs, amount, refund, stateful);
    const Plan plan = LoadPlan(info.id);

    UniValue out(UniValue::VOBJ);
    out.pushKV("plan", HexStr(info.id.begin(), info.id.end()));
    out.pushKV("address", EncodeAddress(info.root));
    const CScript script = info.Script();
    out.pushKV("scriptPubKey", HexStr(script.begin(), script.end()));
    out.pushKV("amount", ValueFromAmount(info.amount));
    out.pushKV("locktime", (int64_t)info.locktime);
    out.pushKV("input_total", ValueFromAmount(info.inputTotal));
    out.pushKV("migration_root", HexStr(plan.migrationRoot.begin(), plan.migrationRoot.end()));
    if (info.refund) out.pushKV("refund_root", HexStr(plan.refundRoot.begin(), plan.refundRoot.end()));
    return out;
}

UniValue pstbrelease(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 3)
        throw std::runtime_error(
            "pstbrelease \"plan\" \"txid:vout\" {\"address\":amount,...}\n"
            "\nChoose the payment and sign the PSTB v3 sweep for a funded commitment. The legacy\n"
            "keys sign now (SIGHASH_NONE, locktime H_S-1), then the migration key signs the payment.\n"
            "The fee is the inputs plus the commitment minus the payments. The transaction is\n"
            "not broadcast. To change the payment or fee, call again: each call uses one more\n"
            "SHRINCS signature. A different funding outpoint needs its own release signature.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. plan       (string, required) plan id from pstbprepare\n"
            "2. outpoint   (string, required) the funded commitment \"txid:vout\"\n"
            "3. outputs    (object, required) address -> amount (P2MR or P2SH; no P2PKH or data)\n"
            "\nResult: {hex, txid, fee, ready (valid for the next block on this chain)}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool ready = false;
    std::vector<std::pair<CScript, CAmount> > outputs;
    const UniValue& outs = request.params[2].get_obj();
    for (const std::string& name : outs.getKeys()) outputs.push_back({ParseDestination(name), AmountFromValue(outs[name])});
    CAmount fee = 0;
    const CMutableTransaction tx = ReleasePSTB(ParsePlanId(request.params[0]), ParseOutpoint(request.params[1]), outputs, fee, ready);
    UniValue out = Signed(tx, ready);
    out.pushKV("fee", ValueFromAmount(fee));
    return out;
}

UniValue pstbrefund(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 3)
        throw std::runtime_error(
            "pstbrefund \"plan\" \"txid:vout\" fee\n"
            "\nSign the delayed refund of an unused PSTB commitment to the plan's refund key.\n"
            "The refund output is a wallet P2MR key (purpose pstb-refund). Not broadcast.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nResult: {hex, txid, ready (valid for the next block on this chain)}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool ready = false;
    const uint256 id = ParsePlanId(request.params[0]);
    const COutPoint p = ParseOutpoint(request.params[1]);
    const CMutableTransaction tx = RefundPSTB(id, p, AmountFromValue(request.params[2]), ready);
    return Signed(tx, ready);
}

UniValue listpstbplans(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listpstbplans\n"
            "\nList the wallet's PSTB plans with the funding this wallet knows about.\n"
            "\nResult: [{plan, address, amount, refund, locktime, inputs, input_total, funding, funding_height}]\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue result(UniValue::VARR);
    for (const PSTBPlanInfo& info : ListPSTBPlans()) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("plan", HexStr(info.id.begin(), info.id.end()));
        o.pushKV("address", EncodeAddress(info.root));
        o.pushKV("amount", ValueFromAmount(info.amount));
        o.pushKV("refund", info.refund);
        o.pushKV("locktime", (int64_t)info.locktime);
        UniValue ins(UniValue::VARR);
        for (const COutPoint& p : info.inputs) ins.push_back(p.hash.GetHex() + ":" + std::to_string(p.n));
        o.pushKV("inputs", ins);
        o.pushKV("input_total", ValueFromAmount(info.inputTotal));
        COutPoint funding;
        int height = 0;
        if (FindPSTBFunding(info, funding, height)) {
            o.pushKV("funding", funding.hash.GetHex() + ":" + std::to_string(funding.n));
            o.pushKV("funding_height", height);
        }
        result.push_back(o);
    }
    return result;
}

const CRPCCommand commands[] = {
    {"wallet", "pstbprepare", &pstbprepare, false, {"inputs", "commitment", "options"}},
    {"wallet", "pstbrelease", &pstbrelease, false, {"plan", "outpoint", "outputs"}},
    {"wallet", "pstbrefund", &pstbrefund, false, {"plan", "outpoint", "fee"}},
    {"wallet", "listpstbplans", &listpstbplans, false, {}},
};
} // namespace

void RegisterPSTBRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
    AddLoadHook(RelockPSTB);
}
} // namespace dipwallet
