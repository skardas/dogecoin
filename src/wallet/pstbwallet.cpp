// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// DIP-PSTB wallet: the signed approval template, the commitment, the release and
// the refund. Validation stays in pstb.h; this file only signs.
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

#include <algorithm>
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

// The plan holds the signed template (t0), the migration key's root and the
// commitment body.
struct Plan {
    int32_t version = 6; // plan layout; 3 to 5 were earlier draft layouts
    CMutableTransaction t0;
    uint256 migrationRoot;
    int64_t amount = 0;
    Bytes body;

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(t0);
        READWRITE(migrationRoot);
        READWRITE(amount);
        READWRITE(body);
    }
    uint256 Root() const { return dip::Leaf(0xd6, body); }
    uint256 C() const
    {
        uint256 c;
        std::copy(body.begin(), body.begin() + 32, c.begin());
        return c;
    }
};

class PlanDB : public CDB
{
public:
    // Named from the setting so the records can be read while the wallet loads.
    PlanDB() : CDB(GetArg("-wallet", DEFAULT_WALLET_DAT), "r+", true) {}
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
            if (p.version == 6) out.push_back(p); // skip plans of other PSTB versions
        }
        cursor->close();
        return out;
    }
};

// The wallet watches every plan's commitment, so it also sees a funding that
// someone else (a sponsor) made.
void PlanRoots(std::vector<uint256>& roots)
{
    PlanDB db;
    for (const Plan& plan : db.All()) roots.push_back(plan.Root());
}

PSTBPlanInfo Info(const Plan& plan);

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
        if (GetPSTBState(Info(plan)) == PSTBState::REFUNDED) continue;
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

Plan LoadPlan(const uint256& c)
{
    Plan plan;
    PlanDB db;
    if (!db.Get(c, plan) || plan.version != 6) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown PSTB plan");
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
    info.locktime = plan.t0.nLockTime;
    info.migrationRoot = plan.migrationRoot;
    Entry migration;
    info.stateful = LoadEntry(plan.migrationRoot, migration) && migration.UsesStateful();
    for (const CTxIn& txin : plan.t0.vin) {
        info.inputs.push_back(txin.prevout);
        // Inputs may be spent already; take the value from the wallet.
        auto it = pwalletMain->mapWallet.find(txin.prevout.hash);
        if (it != pwalletMain->mapWallet.end() && txin.prevout.n < it->second.tx->vout.size())
            info.inputTotal += it->second.tx->vout[txin.prevout.n].nValue;
    }
    return info;
}

// The commitment must be a funded output of this plan.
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

// Refuse before signing if a transaction that spends one of the inputs is
// already in the wallet or the mempool: signing again would use another
// stateful SHRINCS position for a transaction that the node rejects.
void CheckNotSent(const CMutableTransaction& tx)
{
    for (const CTxIn& txin : tx.vin)
        if (SpentInMempool(txin.prevout) || pwalletMain->IsSpent(txin.prevout.hash, txin.prevout.n))
            throw JSONRPCError(RPC_WALLET_ERROR, "Already sent, waiting for confirmation: a transaction spends " +
                                                     txin.prevout.hash.GetHex() + ":" + std::to_string(txin.prevout.n));
}

// The plan's sweep: the signed template plus the commitment input.
bool IsSweep(const PSTBPlanInfo& plan, const CTransaction& tx)
{
    if (tx.vin.size() != plan.inputs.size() + 1 || tx.vout.size() != 1 ||
        tx.vout[0].scriptPubKey != CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end()))
        return false;
    for (size_t i = 0; i < plan.inputs.size(); ++i)
        if (tx.vin[i].prevout != plan.inputs[i]) return false;
    return true;
}

// No new P2PKH outputs from H_S, as in dip::Check.
std::string NoLegacyOutputs(const CScript& script)
{
    if (dip::Legacy(script) && PSTBPhaseAt(chainActive.Height() + 1) == PSTBPhase::MANDATORY)
        return strprintf("From block %d new P2PKH outputs are not allowed. Send to a P2MR address.", PSTBHeight());
    return std::string();
}

// From H_S a P2PKH coin moves only in a sweep, as in dip::Check.
std::string NoLegacyInputs(const CScript& script)
{
    if (dip::Legacy(script) && PSTBPhaseAt(chainActive.Height() + 1) == PSTBPhase::MANDATORY)
        return strprintf("From block %d legacy (P2PKH) coins can move only with a PSTB plan. "
                         "Use File > Migrate legacy coins (PSTB).", PSTBHeight());
    return std::string();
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
    // A refunded plan is over: free its legacy coins for a new plan, unless
    // another plan uses them.
    std::set<COutPoint> keep, release;
    for (const PSTBPlanInfo& info : out) {
        const bool refunded = GetPSTBState(info) == PSTBState::REFUNDED;
        for (const COutPoint& p : info.inputs) (refunded ? release : keep).insert(p);
    }
    for (const COutPoint& p : release)
        if (!keep.count(p)) pwalletMain->UnlockCoin(p);
    return out;
}

PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, CAmount amount, bool stateful)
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
        t0.vin.push_back(CTxIn(p, CScript(), 0xfffffffe));
        spent.push_back(out);
    }
    if (t0.vin.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "No inputs");
    Entry migration;
    std::string error;
    if (!NewEntry("B", "pstb-migration", stateful, migration, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    Plan plan;
    plan.migrationRoot = migration.Root();
    plan.amount = amount;
    // The one output hands all the coins to the migration key. The fee is
    // the commitment value, which is added at release.
    CAmount total = 0;
    for (const CTxOut& out : spent) total += out.nValue;
    t0.vout.push_back(CTxOut(total, CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end())));
    // Sign now, before the commitment exists (ALL|ANYONECANPAY). The
    // commitment holds the hash of this signed template, so it proves that
    // its maker held every legacy key.
    for (unsigned i = 0; i < t0.vin.size(); ++i) {
        if (!SignSignature(*pwalletMain, spent[i].scriptPubKey, t0, i, spent[i].nValue, SIGHASH_ALL | SIGHASH_ANYONECANPAY))
            throw JSONRPCError(RPC_WALLET_ERROR, "Legacy signature failed for input " + std::to_string(i));
        if (!dip::pstb::LegacyKey(t0.vin[i].scriptSig))
            throw JSONRPCError(RPC_WALLET_ERROR, "Legacy signature does not have the PSTB form");
    }
    dip::Buffer record;
    record << Params().GetConsensus(0).hashGenesisBlock << CTransaction(t0).GetHash();
    const uint256 c = dip::Hash256(record, "DogePQ/PSTB/Record");
    // body = C || P: the commitment names the migration key itself.
    const Bytes& pub = migration.clauses[0].pub;
    if (pub.size() != 48) throw JSONRPCError(RPC_WALLET_ERROR, "Migration key has the wrong size");
    plan.body.assign(c.begin(), c.end());
    plan.body.insert(plan.body.end(), pub.begin(), pub.end());
    plan.t0 = t0;
    {
        PlanDB db;
        if (!db.Put(plan)) throw JSONRPCError(RPC_WALLET_ERROR, "Could not write wallet.dat");
    }
    for (const CTxIn& txin : t0.vin) pwalletMain->LockCoin(txin.prevout);
    WatchRoot(plan.Root());

    return Info(plan);
}

CMutableTransaction ReleasePSTB(const uint256& id, const COutPoint& p, CAmount& fee, bool& ready)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    const CTxOut funding = Commitment(plan, p);
    Entry migration;
    if (!LoadEntry(plan.migrationRoot, migration)) throw JSONRPCError(RPC_WALLET_ERROR, "Migration key missing from wallet.dat");

    // The template is already signed by the legacy keys. Add the commitment.
    CMutableTransaction tx = plan.t0;
    tx.vin.push_back(CTxIn(p, CScript(), DipDelay()));
    CCoinsViewCache view(pcoinsTip);
    CAmount in = 0;
    for (const CTxIn& txin : tx.vin) {
        if (!view.HaveCoins(txin.prevout.hash) || !view.AccessCoins(txin.prevout.hash)->IsAvailable(txin.prevout.n))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Input already spent: " + txin.prevout.ToString());
        in += view.GetOutputFor(txin).nValue;
    }
    CheckNotSent(tx);
    fee = in - tx.vout[0].nValue;
    dip::Buffer release;
    release << Params().GetConsensus(0).hashGenesisBlock << CTransaction(tx).GetHash();
    WriteCompactSize(release, tx.vin.size());
    for (const CTxIn& txin : tx.vin) release << view.GetOutputFor(txin);
    Bytes sig;
    std::string error;
    if (!SignClause(migration, 0, dip::Hash256(release, "DogePQ/PSTB/Release"), sig, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    tx.vin.back().scriptWitness.stack = {sig, plan.body, Bytes{0xd7}};
    ready = Ready(tx);
    return tx;
}

CMutableTransaction RefundPSTB(const uint256& id, const COutPoint& p, CAmount fee, bool& ready)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    const CTxOut funding = Commitment(plan, p);
    if (fee < 0 || fee >= funding.nValue) throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee must leave a positive refund");
    Entry refundKey; // the migration key also signs the refund
    if (!LoadEntry(plan.migrationRoot, refundKey)) throw JSONRPCError(RPC_WALLET_ERROR, "Migration key missing from wallet.dat");

    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 0;
    tx.vin.push_back(CTxIn(p, CScript(), RefundDelay()));
    tx.vout.push_back(CTxOut(funding.nValue - fee, CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end())));
    CheckNotSent(tx);
    dip::Buffer msg;
    msg << Params().GetConsensus(0).hashGenesisBlock << CTransaction(tx).GetHash() << funding;
    Bytes sig;
    std::string error;
    if (!SignClause(refundKey, 0, dip::Hash256(msg, "DogePQ/PSTB/Refund"), sig, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    tx.vin[0].scriptWitness.stack = {sig, plan.body, Bytes{0xd7}};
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
            if (out.scriptPubKey != script || out.nValue <= 0) continue;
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

bool SpentInMempool(const COutPoint& p)
{
    LOCK(mempool.cs);
    return mempool.mapNextTx.count(p) > 0;
}

PSTBState GetPSTBState(const PSTBPlanInfo& plan)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    bool released = false, cancelled = false, pending = false;
    for (const COutPoint& p : plan.inputs) {
        const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
        if (coins && coins->IsAvailable(p.n)) {
            if (SpentInMempool(p)) pending = true;
            continue;
        }
        // Spent in the chain: by the plan's sweep or by another transaction.
        bool sweep = false;
        for (const auto& item : pwalletMain->mapWallet) {
            const CWalletTx& wtx = item.second;
            if (wtx.GetDepthInMainChain() <= 0) continue;
            for (const CTxIn& txin : wtx.tx->vin)
                if (txin.prevout == p) sweep = IsSweep(plan, *wtx.tx);
        }
        if (sweep) released = true;
        else cancelled = true;
    }
    if (released && !cancelled) return PSTBState::RELEASED;
    // A refund ends the plan. Check it before the legacy coins: a new plan may
    // spend them later, and that must not change what happened to this one.
    COutPoint funding, refund;
    int height = 0;
    CAmount value = 0;
    if (!FindPSTBFunding(plan, funding, height) && FindPSTBRefund(plan, refund, value)) return PSTBState::REFUNDED;
    if (cancelled) return PSTBState::CANCELLED;
    if (pending) return PSTBState::PENDING;
    return PSTBState::OPEN;
}

bool FindPSTBRefund(const PSTBPlanInfo& plan, COutPoint& refund, CAmount& value)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    // A confirmed wallet transaction other than the sweep that spends a
    // commitment of the plan.
    const CScript script = plan.Script();
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        if (wtx.GetDepthInMainChain() <= 0 || IsSweep(plan, *wtx.tx) || wtx.tx->vout.empty()) continue;
        for (const CTxIn& txin : wtx.tx->vin) {
            auto prev = pwalletMain->mapWallet.find(txin.prevout.hash);
            if (prev != pwalletMain->mapWallet.end() && txin.prevout.n < prev->second.tx->vout.size() &&
                prev->second.tx->vout[txin.prevout.n].scriptPubKey == script) {
                refund = COutPoint(item.first, 0);
                value = wtx.tx->vout[0].nValue;
                return true;
            }
        }
    }
    return false;
}

std::string PSTBStatus(const PSTBPlanInfo& plan)
{
    const PSTBState state = GetPSTBState(plan);
    if (state != PSTBState::OPEN) return PSTBStateName(state);
    COutPoint funding;
    int height = 0;
    if (!FindPSTBFunding(plan, funding, height)) return "open";
    // The same heights as the dialog: release from max(H_S, h + N).
    const int next = chainActive.Height() + 1;
    return height > 0 && next >= std::max<int>(PSTBHeight(), height + DipDelay()) ? "ready" : "funded";
}

const char* PSTBStateName(PSTBState state)
{
    switch (state) {
    case PSTBState::PENDING: return "pending";
    case PSTBState::RELEASED: return "released";
    case PSTBState::CANCELLED: return "cancelled";
    case PSTBState::REFUNDED: return "refunded";
    default: return "open";
    }
}

namespace {
UniValue pstbprepare(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error(
            "pstbprepare [\"txid:vout\",...] commitment ( {\"stateful\":bool} )\n"
            "\nMake a PSTB plan (DIP-PSTB) for the wallet's own P2PKH coins.\n"
            "The legacy keys sign now (ALL|ANYONECANPAY, locktime H_S-1): one output hands all the\n"
            "coins to a new migration key. The commitment holds the hash of this signed template.\n"
            "Fund the returned address with `commitment` DOGE (best from P2MR coins), wait until\n"
            "both H_S and N blocks after the funding, then pstbrelease. The commitment is the sweep's fee.\n"
            "The wallet keeps the inputs locked, also across restarts.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. inputs      (array, required) P2PKH coins in signing order\n"
            "2. commitment  (numeric, required) value the wallet pays into the commitment. Any positive value is valid; the sweep spends it too.\n"
            "3. options     (object, optional)\n"
            "   \"stateful\": bool, default false. Allow a stateful SHRINCS release signature.\n"
            "\nResult: {plan, address, scriptPubKey, amount, locktime, input_total, migration_root}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool stateful = false;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        const UniValue& o = request.params[2].get_obj();
        for (const std::string& k : o.getKeys())
            if (k != "stateful") throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
        if (!find_value(o, "stateful").isNull()) stateful = find_value(o, "stateful").get_bool();
    }
    const CAmount amount = AmountFromValue(request.params[1]);
    std::vector<COutPoint> inputs;
    const UniValue& list = request.params[0].get_array();
    for (size_t i = 0; i < list.size(); ++i) inputs.push_back(ParseOutpoint(list[i]));
    const PSTBPlanInfo info = PreparePSTB(inputs, amount, stateful);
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
    return out;
}

UniValue pstbrelease(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "pstbrelease \"plan\" \"txid:vout\"\n"
            "\nFinish the PSTB sweep for a funded commitment: add the commitment input to the\n"
            "signed template, then the migration key signs. The one output pays all the legacy\n"
            "coins to the migration key's own P2MR address; spend them from there with sendp2mr.\n"
            "The fee is the commitment value. The transaction is not broadcast. Each call uses\n"
            "one more SHRINCS signature. Refused while a transaction that spends the plan's coins\n"
            "is in the wallet or the mempool.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. plan       (string, required) plan id from pstbprepare\n"
            "2. outpoint   (string, required) the funded commitment \"txid:vout\"\n"
            "\nResult: {hex, txid, fee, ready (valid for the next block on this chain)}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool ready = false;
    CAmount fee = 0;
    const CMutableTransaction tx = ReleasePSTB(ParsePlanId(request.params[0]), ParseOutpoint(request.params[1]), fee, ready);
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
            "\nSign the delayed refund of an unused PSTB commitment with the plan's migration key.\n"
            "The refund pays to that key's own P2MR address (purpose pstb-migration). Not broadcast.\n"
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
            "\nResult: [{plan, address, amount, locktime, inputs, input_total, migration_root, stateful,\n"
            "          status, funding, funding_height}]\n"
            "status: open (waiting for funding), funded (release not valid yet), ready (the release is\n"
            "valid in the next block), pending (a spend of the legacy coins waits in the mempool), released\n"
            "(the plan's sweep confirmed), cancelled (a legacy coin was spent by another transaction) or\n"
            "refunded (the commitment went back to the migration key; the legacy coins are unlocked;\n"
            "refund and refund_amount show the refund output).\n"
            "funding is also found when someone else paid the commitment address.\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue result(UniValue::VARR);
    for (const PSTBPlanInfo& info : ListPSTBPlans()) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("plan", HexStr(info.id.begin(), info.id.end()));
        o.pushKV("address", EncodeAddress(info.root));
        o.pushKV("amount", ValueFromAmount(info.amount));
        o.pushKV("locktime", (int64_t)info.locktime);
        UniValue ins(UniValue::VARR);
        for (const COutPoint& p : info.inputs) ins.push_back(p.hash.GetHex() + ":" + std::to_string(p.n));
        o.pushKV("inputs", ins);
        o.pushKV("input_total", ValueFromAmount(info.inputTotal));
        o.pushKV("migration_root", HexStr(info.migrationRoot.begin(), info.migrationRoot.end()));
        o.pushKV("stateful", info.stateful);
        o.pushKV("status", PSTBStatus(info));
        COutPoint funding, refund;
        int height = 0;
        CAmount refundValue = 0;
        if (FindPSTBFunding(info, funding, height)) {
            o.pushKV("funding", funding.hash.GetHex() + ":" + std::to_string(funding.n));
            o.pushKV("funding_height", height);
        } else if (GetPSTBState(info) == PSTBState::REFUNDED && FindPSTBRefund(info, refund, refundValue)) {
            o.pushKV("refund", refund.hash.GetHex() + ":" + std::to_string(refund.n));
            o.pushKV("refund_amount", ValueFromAmount(refundValue));
        }
        result.push_back(o);
    }
    return result;
}

const CRPCCommand commands[] = {
    {"wallet", "pstbprepare", &pstbprepare, false, {"inputs", "commitment", "options"}},
    {"wallet", "pstbrelease", &pstbrelease, false, {"plan", "outpoint"}},
    {"wallet", "pstbrefund", &pstbrefund, false, {"plan", "outpoint", "fee"}},
    {"wallet", "listpstbplans", &listpstbplans, false, {}},
};
} // namespace

void RegisterPSTBRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
    EnablePSTB();
    AddLoadHook(RelockPSTB);
    AddWatchSource(PlanRoots);
    SetOutputRule(NoLegacyOutputs);
    SetInputRule(NoLegacyInputs);
}
} // namespace dipwallet
