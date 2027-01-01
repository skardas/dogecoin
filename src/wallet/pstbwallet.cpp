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
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/sign.h"
#include "util.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "txmempool.h"
#include "validation.h"
#include "wallet/db.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"
#include "wallet/lkmswallet.h"
#include "wallet/pstbwallet.h"
#include "wallet/wallet.h"

#include <algorithm>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <tuple>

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
        if (GetPSTBState(Info(plan)) == PSTBState::REFUNDED || lkmswallet::IsPlanCancelled(plan.C())) continue;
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
    if (!plan.t0.vout.empty()) info.outputValue = plan.t0.vout[0].nValue;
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

std::string Text(const COutPoint& p) { return p.hash.GetHex() + ":" + std::to_string(p.n); }

// The mempool transaction that spends `p`, or null.
CTransactionRef MempoolSpender(const COutPoint& p)
{
    LOCK(mempool.cs);
    auto it = mempool.mapNextTx.find(p);
    if (it == mempool.mapNextTx.end()) return CTransactionRef();
    return mempool.get(it->second->GetHash());
}

// Refuse before signing if a transaction that spends one of the inputs is
// already in the wallet or the mempool: signing again would use another
// stateful SHRINCS position for a transaction that the node rejects, and two
// sweeps that share a legacy coin must not wait at the same time.
// With `replaceOf`, one waiting sweep of that same plan with another
// commitment may be replaced by this one if `newFee` is higher.
void CheckNotSent(const CMutableTransaction& tx, const PSTBPlanInfo* replaceOf = nullptr, CAmount newFee = 0)
{
    std::set<uint256> waiting;
    for (const CTxIn& txin : tx.vin) {
        const CTransactionRef spender = MempoolSpender(txin.prevout);
        if (spender && replaceOf) {
            waiting.insert(spender->GetHash());
            continue;
        }
        if (spender || pwalletMain->IsSpent(txin.prevout.hash, txin.prevout.n))
            throw JSONRPCError(RPC_WALLET_ERROR, "Already sent, waiting for confirmation: a transaction spends " + Text(txin.prevout));
    }
    if (!replaceOf || waiting.empty()) return;
    if (waiting.size() != 1)
        throw JSONRPCError(RPC_WALLET_ERROR, "Several waiting transactions spend these coins. Only one waiting sweep of the same plan can be replaced.");
    CTransactionRef old;
    {
        LOCK(mempool.cs);
        old = mempool.get(*waiting.begin());
    }
    if (!old || !IsPSTBSweepOf(*replaceOf, *old))
        throw JSONRPCError(RPC_WALLET_ERROR, "Only a waiting sweep of the same plan can be replaced. A new plan cannot cancel a sent sweep.");
    if (old->vin.back().prevout == tx.vin.back().prevout)
        throw JSONRPCError(RPC_WALLET_ERROR, "The waiting sweep already uses this commitment. To retry, send the same transaction again.");
    CCoinsViewCache view(pcoinsTip);
    CAmount oldFee = -old->GetValueOut();
    for (const CTxIn& txin : old->vin) {
        const CCoins* coins = view.AccessCoins(txin.prevout.hash);
        if (!coins || !coins->IsAvailable(txin.prevout.n))
            throw JSONRPCError(RPC_WALLET_ERROR, "The waiting sweep spends an unconfirmed output");
        oldFee += coins->vout[txin.prevout.n].nValue;
    }
    // The mempool takes a replacement only with a higher fee and fee rate,
    // and the difference must pay for its own relay. The new witness may be a
    // little larger (another stateful position), so keep a margin.
    const int64_t size = GetVirtualTransactionSize(*old), margin = 200;
    if (newFee - oldFee < ::incrementalRelayFee.GetFee(size + margin) || newFee * size <= oldFee * (size + margin))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The new commitment must give a clearly higher fee than the waiting sweep "
                                                       "(%s DOGE). Fund a larger commitment.", FormatMoney(oldFee)));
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
    // A normal spend of another coin of a key that a migration protects
    // would show that key (Legacy Key Migration Safety).
    if (pwalletMain) return lkmswallet::ProtectedKeyMessage(script);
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

std::vector<PSTBPlanInfo> LoadPSTBPlans()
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

std::vector<PSTBPlanInfo> ListPSTBPlans()
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    std::vector<PSTBPlanInfo> out = LoadPSTBPlans();
    // A refunded or cancelled plan is over: free its legacy coins for a new
    // plan, unless another plan uses them.
    std::set<COutPoint> keep, release;
    for (const PSTBPlanInfo& info : out) {
        const bool over = GetPSTBState(info) == PSTBState::REFUNDED || lkmswallet::IsPlanCancelled(info.id);
        for (const COutPoint& p : info.inputs) (over ? release : keep).insert(p);
    }
    for (const COutPoint& p : release)
        if (!keep.count(p)) pwalletMain->UnlockCoin(p);
    return out;
}

int PSTBReleaseHeight(int height, int hs, int delay) { return std::max(hs, height + delay); }

int PSTBRefundHeight(int height, int refundDelay) { return height + refundDelay; }

PSTBFundingState PSTBUnspentState(int height, int next, int hc, int hs, int delay, int refundDelay,
                                  bool sweepPossible, bool& canRelease, bool& canRefund)
{
    canRelease = canRefund = false;
    if (height <= 0 || height < hc) return PSTBFundingState::UNUSABLE;
    canRefund = next >= PSTBRefundHeight(height, refundDelay);
    if (sweepPossible) {
        canRelease = next >= PSTBReleaseHeight(height, hs, delay);
        return canRelease ? PSTBFundingState::READY : PSTBFundingState::WAITING;
    }
    return canRefund ? PSTBFundingState::REFUNDABLE : PSTBFundingState::REFUND_WAITING;
}

bool ChooseReleaseFunding(const std::vector<PSTBFunding>& fundings, COutPoint& out)
{
    for (PSTBFundingState want : {PSTBFundingState::READY, PSTBFundingState::WAITING})
        for (const PSTBFunding& f : fundings)
            if (f.state == want) {
                out = f.outpoint;
                return true;
            }
    return false;
}

bool ChooseRefundFunding(const std::vector<PSTBFunding>& fundings, COutPoint& out)
{
    auto open = [](const PSTBFunding& f) {
        return f.state == PSTBFundingState::READY || f.state == PSTBFundingState::WAITING ||
               f.state == PSTBFundingState::REFUNDABLE || f.state == PSTBFundingState::REFUND_WAITING;
    };
    for (bool needRefund : {true, false})
        for (const PSTBFunding& f : fundings)
            if (open(f) && (f.canRefund || !needRefund)) {
                out = f.outpoint;
                return true;
            }
    return false;
}

bool IsPSTBSweepOf(const PSTBPlanInfo& plan, const CTransaction& tx)
{
    if (tx.vin.size() != plan.inputs.size() + 1 || tx.vout.size() != 1 ||
        tx.vout[0].scriptPubKey != CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end()))
        return false;
    for (size_t i = 0; i < plan.inputs.size(); ++i)
        if (tx.vin[i].prevout != plan.inputs[i]) return false;
    // The commitment witness is [signature, body, d7] and body = C || P.
    const std::vector<Bytes>& stack = tx.vin.back().scriptWitness.stack;
    return stack.size() == 3 && stack[1].size() == 80 && std::equal(plan.id.begin(), plan.id.end(), stack[1].begin());
}

std::string CheckMigrationEntry(const Entry& entry, int stateful)
{
    if (entry.policy != "B" || entry.clauses.size() != 1 || entry.clauses[0].suite != dipsign::SUITE_SHRINCS ||
        entry.clauses[0].pub.size() != 48)
        return "The migration address must be a policy B address (one SHRINCS key). Use another address or a new migration key.";
    const bool keyStateful = entry.UsesStateful();
    if (stateful >= 0 && (stateful == 1) != keyStateful)
        return keyStateful ? "The stateful option does not match the migration key: this key is stateful."
                           : "The stateful option does not match the migration key: this key is stateless.";
    if (keyStateful && StatefulRemaining(entry) <= 0)
        return "This stateful migration key has no stateful signatures left. Use a new migration key.";
    return std::string();
}

PSTBPlanInfo PreparePSTB(const std::vector<COutPoint>& inputs, CAmount amount, const PSTBPrepareOptions& options,
                         bool* existing)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    if (PSTBPhaseAt(chainActive.Height() + 1) == PSTBPhase::INACTIVE || PSTBHeight() <= 0)
        throw JSONRPCError(RPC_MISC_ERROR, "PSTB commitments are not protected yet on this chain");
    const int64_t hs = PSTBHeight();
    if (amount <= 0 || !MoneyRange(amount)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Commitment must be positive");
    if (options.stateful < -1 || options.stateful > 1) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid stateful option");

    // Check a reused migration key before any legacy key signs.
    Entry migration;
    if (options.reuse) {
        if (!LoadEntry(options.migrationRoot, migration))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The migration address is not a key of this wallet");
        const std::string why = CheckMigrationEntry(migration, options.stateful);
        if (!why.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, why);
        for (const Clause& c : migration.clauses)
            if (!pwalletMain->HaveKey(c.anchor.GetID()))
                throw JSONRPCError(RPC_WALLET_ERROR, "This wallet cannot sign for the migration address");
    }

    // Legacy Key Migration Safety: by default every other eligible coin of
    // the same legacy keys joins the plan, before any key signs.
    std::vector<COutPoint> all = inputs;
    CAmount outputValue = options.outputValue;
    if (!options.allowIncomplete || options.coverage) {
        std::vector<COutPoint> added;
        all = lkmswallet::ExpandPlanInputs(inputs, options.allowIncomplete, added, options.coverage);
        // A given output value keeps the fee the caller meant for the given coins.
        if (outputValue) {
            for (const COutPoint& p : added) {
                const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
                if (coins && coins->IsAvailable(p.n)) outputValue += coins->vout[p.n].nValue;
            }
        }
    }

    CMutableTransaction t0;
    t0.nVersion = 2;
    t0.nLockTime = hs - 1;
    std::vector<CTxOut> spent;
    std::set<COutPoint> seen;
    for (const COutPoint& p : all) {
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
    // The one output hands the coins to the migration key. By default it
    // takes all of them, so the fee is the commitment value, which is added
    // at release. A smaller output value adds the rest to the fee.
    CAmount total = 0;
    for (const CTxOut& out : spent) total += out.nValue;
    const CAmount value = outputValue ? outputValue : total;
    if (value <= 0 || value > total)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The output value must be positive and at most the sum of the coins (" +
                                                      FormatMoney(total) + " DOGE)");
    if (CTxOut(value, CScript() << OP_2 << Bytes(32)).IsDust(nHardDustLimit))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The output value is too small (dust)");
    std::string error;
    if (!options.reuse && !NewEntry("B", "pstb-migration", options.stateful == 1, migration, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    Plan plan;
    plan.migrationRoot = migration.Root();
    plan.amount = amount;
    t0.vout.push_back(CTxOut(value, CScript() << OP_2 << Bytes(plan.migrationRoot.begin(), plan.migrationRoot.end())));
    // Sign now, before the commitment exists (ALL|ANYONECANPAY). The
    // commitment holds the hash of this signed template, so it proves that
    // its maker held every legacy key. Legacy signatures are deterministic:
    // the same template with the same key gives the same plan again.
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
        Plan old;
        const bool known = db.Get(c, old) && old.version == 6;
        if (existing) *existing = known;
        if (known && old.body != plan.body) throw JSONRPCError(RPC_WALLET_ERROR, "A stored plan with this id differs");
        if (!db.Put(plan)) throw JSONRPCError(RPC_WALLET_ERROR, "Could not write wallet.dat");
        lkmswallet::Invalidate();
    }
    for (const CTxIn& txin : t0.vin) pwalletMain->LockCoin(txin.prevout);
    WatchRoot(plan.Root());

    return Info(plan);
}

CMutableTransaction ReleasePSTB(const uint256& id, const COutPoint& p, CAmount& fee, bool& ready, bool replace,
                                bool allowIncomplete, bool allowHighFee, UniValue* coverage)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    const PSTBPlanInfo info = Info(plan);
    const CTxOut funding = Commitment(plan, p);
    const int h = pcoinsTip->AccessCoins(p.hash)->nHeight;
    if (h < PSTBCommitHeight())
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("This commitment was confirmed in block %d, before block %d. "
                                                            "It is not a PSTB commitment.", h, PSTBCommitHeight()));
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
    // Every legacy coin must be older than the commitment, or this sweep can
    // never be valid: refuse before the migration key signs.
    for (size_t i = 0; i + 1 < tx.vin.size(); ++i)
        if ((int)view.AccessCoins(tx.vin[i].prevout.hash)->nHeight >= h)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("A legacy coin of this plan is not older than this commitment "
                                                                "(block %d), so it can never release the plan. Refund it from block %d.",
                                                                h, PSTBRefundHeight(h, RefundDelay())));
    fee = in - tx.vout[0].nValue;
    CheckNotSent(tx, replace ? &info : nullptr, fee);
    if (replace && chainActive.Height() + 1 < PSTBReleaseHeight(h, PSTBHeight(), DipDelay()))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("A replacement must be valid now. This commitment can release from block %d.",
                                                            PSTBReleaseHeight(h, PSTBHeight(), DipDelay())));
    // Wallet checks before the migration key signs (Legacy Key Migration Safety).
    lkmswallet::CheckReleaseSafety(info, fee, allowIncomplete, allowHighFee, coverage);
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

CMutableTransaction RefundPSTB(const uint256& id, const COutPoint& p, CAmount fee, bool& ready, bool allowHighFee)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const Plan plan = LoadPlan(id);
    const CTxOut funding = Commitment(plan, p);
    if (fee < 0 || fee >= funding.nValue) throw JSONRPCError(RPC_INVALID_PARAMETER, "Fee must leave a positive refund");
    lkmswallet::CheckRefundSafety(fee, allowHighFee);
    const int h = pcoinsTip->AccessCoins(p.hash)->nHeight;
    if (h < PSTBCommitHeight())
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("This commitment was confirmed in block %d, before block %d. "
                                                            "It is not a PSTB commitment.", h, PSTBCommitHeight()));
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

std::vector<PSTBFunding> ListPSTBFundings(const PSTBPlanInfo& plan)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const CScript script = plan.Script();
    const int tip = chainActive.Height(), next = tip + 1;
    const int hc = PSTBCommitHeight(), hs = PSTBHeight(), n = DipDelay(), nr = RefundDelay();
    // The sweep needs every legacy coin unspent and older than the funding.
    bool legacyUnspent = true;
    int newestBirth = 0;
    for (const COutPoint& p : plan.inputs) {
        const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
        if (!coins || !coins->IsAvailable(p.n)) legacyUnspent = false;
        else newestBirth = std::max<int>(newestBirth, coins->nHeight);
    }
    // Confirmed wallet transactions by the outputs they spend, made once if needed.
    std::map<COutPoint, const CWalletTx*> spenders;
    bool haveSpenders = false;
    std::vector<PSTBFunding> out;
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        for (unsigned i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& txout = wtx.tx->vout[i];
            if (txout.scriptPubKey != script || txout.nValue <= 0) continue;
            const int depth = wtx.GetDepthInMainChain();
            if (depth < 0 || (depth == 0 && !wtx.InMempool())) continue;
            PSTBFunding f;
            f.outpoint = COutPoint(item.first, i);
            f.amount = txout.nValue;
            if (depth == 0) {
                f.state = PSTBFundingState::UNCONFIRMED;
                out.push_back(f);
                continue;
            }
            f.height = tip - depth + 1;
            f.releaseAt = PSTBReleaseHeight(f.height, hs, n);
            f.refundAt = PSTBRefundHeight(f.height, nr);
            const CCoins* coins = pcoinsTip->AccessCoins(item.first);
            if (coins && coins->IsAvailable(i)) {
                const CTransactionRef spender = MempoolSpender(f.outpoint);
                if (spender) {
                    f.spentBy = spender->GetHash();
                    f.state = spender->vin.size() > 1 ? PSTBFundingState::SWEEP_PENDING : PSTBFundingState::REFUND_PENDING;
                } else {
                    f.state = PSTBUnspentState(f.height, next, hc, hs, n, nr, legacyUnspent && newestBirth < f.height,
                                               f.canRelease, f.canRefund);
                }
            } else {
                if (!haveSpenders) {
                    for (const auto& other : pwalletMain->mapWallet) {
                        if (other.second.GetDepthInMainChain() <= 0) continue;
                        for (const CTxIn& txin : other.second.tx->vin) spenders[txin.prevout] = &other.second;
                    }
                    haveSpenders = true;
                }
                f.state = PSTBFundingState::SPENT;
                auto it = spenders.find(f.outpoint);
                if (it != spenders.end()) {
                    f.spentBy = it->second->GetHash();
                    if (IsPSTBSweepOf(plan, *it->second->tx)) f.state = PSTBFundingState::SWEPT;
                    else if (it->second->tx->vin.size() == 1) f.state = PSTBFundingState::REFUNDED;
                }
            }
            out.push_back(f);
        }
    }
    std::sort(out.begin(), out.end(), [](const PSTBFunding& a, const PSTBFunding& b) {
        const int ha = a.height ? a.height : std::numeric_limits<int>::max();
        const int hb = b.height ? b.height : std::numeric_limits<int>::max();
        return std::tie(ha, a.outpoint) < std::tie(hb, b.outpoint);
    });
    return out;
}

const char* PSTBFundingStateName(PSTBFundingState state)
{
    switch (state) {
    case PSTBFundingState::UNCONFIRMED: return "unconfirmed";
    case PSTBFundingState::WAITING: return "waiting";
    case PSTBFundingState::READY: return "ready";
    case PSTBFundingState::REFUND_WAITING: return "refund-waiting";
    case PSTBFundingState::REFUNDABLE: return "refundable";
    case PSTBFundingState::UNUSABLE: return "unusable";
    case PSTBFundingState::SWEEP_PENDING: return "sweep-pending";
    case PSTBFundingState::REFUND_PENDING: return "refund-pending";
    case PSTBFundingState::SWEPT: return "swept";
    case PSTBFundingState::REFUNDED: return "refunded";
    default: return "spent";
    }
}

bool FindPSTBFunding(const PSTBPlanInfo& plan, COutPoint& funding, int& height)
{
    // A confirmed funding wins over an unconfirmed one, the oldest first.
    for (const PSTBFunding& f : ListPSTBFundings(plan)) {
        if (!f.Unspent()) continue;
        funding = f.outpoint;
        height = f.height;
        return true;
    }
    return false;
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
        // Spent in the chain: by the plan's sweep or by another transaction
        // (also the sweep of another plan that shares the coin).
        bool sweep = false;
        for (const auto& item : pwalletMain->mapWallet) {
            const CWalletTx& wtx = item.second;
            if (wtx.GetDepthInMainChain() <= 0) continue;
            for (const CTxIn& txin : wtx.tx->vin)
                if (txin.prevout == p) sweep = IsPSTBSweepOf(plan, *wtx.tx);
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
    // Cancelled by the user (cancelpstbgroup): the plan is no longer active.
    if (lkmswallet::IsPlanCancelled(plan.id)) return PSTBState::CANCELLED;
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
        if (wtx.GetDepthInMainChain() <= 0 || IsPSTBSweepOf(plan, *wtx.tx) || wtx.tx->vout.empty()) continue;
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
    // The same heights as the dialog: release from max(H_S, h + N).
    bool funded = false, ready = false;
    for (const PSTBFunding& f : ListPSTBFundings(plan)) {
        if (!f.Unspent()) continue;
        funded = true;
        ready = ready || f.canRelease;
    }
    return ready ? "ready" : funded ? "funded" : "open";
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
// A P2MR address of this network that is a key of this wallet.
uint256 ParseMigrationAddress(const UniValue& v)
{
    const std::string text = v.get_str();
    CScript script;
    if (!DecodeAddress(text, script)) {
        if (CBitcoinAddress(text).IsValid())
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The migration address must be a P2MR address, not a legacy address");
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid migration address: not a P2MR address of this network");
    }
    uint256 root;
    std::copy(script.begin() + 2, script.end(), root.begin());
    return root;
}

UniValue FundingJSON(const PSTBFunding& f)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", f.outpoint.hash.GetHex());
    o.pushKV("vout", (int)f.outpoint.n);
    o.pushKV("outpoint", Text(f.outpoint));
    o.pushKV("amount", ValueFromAmount(f.amount));
    o.pushKV("height", f.height);
    if (f.height > 0) {
        o.pushKV("release_height", f.releaseAt);
        o.pushKV("refund_height", f.refundAt);
    }
    o.pushKV("status", PSTBFundingStateName(f.state));
    o.pushKV("can_release", f.canRelease);
    o.pushKV("can_refund", f.canRefund);
    if (!f.spentBy.IsNull()) o.pushKV("spent_by", f.spentBy.GetHex());
    return o;
}

const char* FUNDING_HELP =
    "fundings: every commitment output of the plan that the wallet knows: {txid, vout, outpoint, amount,\n"
    "height (0 = unconfirmed), release_height (max(H_S, height + N)), refund_height (height + 30 N), status,\n"
    "can_release, can_refund, spent_by}. status: unconfirmed, waiting (release not valid yet), ready (release\n"
    "valid in the next block), refund-waiting or refundable (the plan's coins moved, so only a refund is left),\n"
    "unusable (confirmed before H_C), sweep-pending, refund-pending, swept, refunded or spent.\n";

UniValue pstbprepare(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error(
            "pstbprepare [\"txid:vout\",...] commitment ( {\"stateful\":bool,\"migration_address\":\"addr\",\"output_value\":n,\"allow_incomplete\":bool} \"migration_address\" )\n"
            "\nMake a PSTB plan (DIP-PSTB) for the wallet's own P2PKH coins.\n"
            "The legacy keys sign now (ALL|ANYONECANPAY, locktime H_S-1): one output hands the coins to a\n"
            "migration key. The commitment holds the hash of this signed template.\n"
            "Fund the returned address with `commitment` DOGE (best from P2MR coins), wait until\n"
            "both H_S and N blocks after the funding, then pstbrelease. The commitment is the sweep's fee.\n"
            "The address can be funded more than once; each funding has its own wait and refund.\n"
            "The wallet keeps the inputs locked, also across restarts.\n"
            "Migration safety: by default the plan also takes every other eligible coin of the same legacy\n"
            "keys (both address forms), and is refused if a coin of those keys would stay uncovered (locked\n"
            "with lockunspent, watch-only, unconfirmed) or if the wallet cannot tell (not synced, import\n"
            "without rescan). Use allow_incomplete to keep only the given coins; the result says so.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. inputs      (array, required) P2PKH coins in signing order\n"
            "2. commitment  (numeric, required) value the wallet pays into the commitment. Any positive value is valid; the sweep spends it too.\n"
            "3. options     (object, optional)\n"
            "   \"stateful\": bool. For a new key: allow a stateful SHRINCS release signature (default false).\n"
            "               With migration_address: must match the key, or leave it out.\n"
            "   \"migration_address\": a policy B (SHRINCS) P2MR address of this wallet to use again as the\n"
            "               migration key. Default: a new migration key, best for privacy. A key used by several\n"
            "               plans links them. A stateful key shares its signatures between all its plans.\n"
            "   \"output_value\": the value of the one output (default: the sum of the coins). A smaller value\n"
            "               adds the rest to the sweep fee and makes another template for the same coins.\n"
            "               Coins the wallet adds are added to this value too.\n"
            "   \"allow_incomplete\": bool, default false. Use only the given coins, even if other coins of the\n"
            "               same legacy keys stay uncovered.\n"
            "4. migration_address (string, optional) the same as the option\n"
            "\nResult: {plan, address, scriptPubKey, amount, locktime, input_total, output_value, migration_root,\n"
            "         migration_address, stateful, stateful_remaining (stateful keys), existing (true if this\n"
            "         template with this key was already a plan: the same commitment address), coverage\n"
            "         {coverage_status, exposure_status, added_inputs, keys, allow_incomplete}}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    PSTBPrepareOptions options;
    UniValue coverage(UniValue::VOBJ);
    options.coverage = &coverage;
    std::string address;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        const UniValue& o = request.params[2].get_obj();
        for (const std::string& k : o.getKeys())
            if (k != "stateful" && k != "migration_address" && k != "output_value" && k != "allow_incomplete")
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
        options.allowIncomplete = find_value(o, "allow_incomplete").isTrue();
        if (!find_value(o, "stateful").isNull()) options.stateful = find_value(o, "stateful").get_bool() ? 1 : 0;
        if (!find_value(o, "migration_address").isNull()) address = find_value(o, "migration_address").get_str();
        if (!find_value(o, "output_value").isNull()) {
            options.outputValue = AmountFromValue(find_value(o, "output_value"));
            if (options.outputValue <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "The output value must be positive");
        }
    }
    if (request.params.size() > 3 && !request.params[3].isNull()) {
        const std::string positional = request.params[3].get_str();
        if (!address.empty() && address != positional)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Two different migration addresses given");
        address = positional;
    }
    if (!address.empty()) {
        options.reuse = true;
        options.migrationRoot = ParseMigrationAddress(UniValue(address));
    }
    const CAmount amount = AmountFromValue(request.params[1]);
    std::vector<COutPoint> inputs;
    const UniValue& list = request.params[0].get_array();
    for (size_t i = 0; i < list.size(); ++i) inputs.push_back(ParseOutpoint(list[i]));
    bool existing = false;
    const PSTBPlanInfo info = PreparePSTB(inputs, amount, options, &existing);

    UniValue out(UniValue::VOBJ);
    out.pushKV("plan", HexStr(info.id.begin(), info.id.end()));
    out.pushKV("address", EncodeAddress(info.root));
    const CScript script = info.Script();
    out.pushKV("scriptPubKey", HexStr(script.begin(), script.end()));
    out.pushKV("amount", ValueFromAmount(info.amount));
    out.pushKV("locktime", (int64_t)info.locktime);
    out.pushKV("input_total", ValueFromAmount(info.inputTotal));
    out.pushKV("output_value", ValueFromAmount(info.outputValue));
    out.pushKV("migration_root", HexStr(info.migrationRoot.begin(), info.migrationRoot.end()));
    out.pushKV("migration_address", EncodeAddress(info.migrationRoot));
    out.pushKV("stateful", info.stateful);
    Entry migration;
    if (info.stateful && LoadEntry(info.migrationRoot, migration)) out.pushKV("stateful_remaining", StatefulRemaining(migration));
    out.pushKV("existing", existing);
    out.pushKV("coverage", coverage);
    return out;
}

// The funding outpoint given by the caller, or the default one.
COutPoint FundingParam(const JSONRPCRequest& request, size_t index, const uint256& id, bool refund)
{
    if (request.params.size() > index && !request.params[index].isNull()) return ParseOutpoint(request.params[index]);
    const PSTBPlanInfo info = Info(LoadPlan(id));
    const std::vector<PSTBFunding> fundings = ListPSTBFundings(info);
    COutPoint p;
    if (!(refund ? ChooseRefundFunding(fundings, p) : ChooseReleaseFunding(fundings, p)))
        throw JSONRPCError(RPC_INVALID_PARAMETER, refund ? "This plan has no confirmed unspent commitment to refund"
                                                         : "This plan has no confirmed unspent commitment that can release it");
    return p;
}

UniValue pstbrelease(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 3)
        throw std::runtime_error(
            "pstbrelease \"plan\" ( \"txid:vout\" {\"replace\":bool,\"allow_incomplete\":bool,\"allow_high_fee\":bool} )\n"
            "\nFinish the PSTB sweep for a funded commitment: add the commitment input to the\n"
            "signed template, then the migration key signs. The one output pays the legacy\n"
            "coins to the migration key's own P2MR address; spend them from there with sendp2mr.\n"
            "The fee is the commitment value. The transaction is not broadcast. Each call uses\n"
            "one more SHRINCS signature. Refused before signing while a transaction that spends\n"
            "the plan's coins (also the sweep of another plan with a shared coin) or the commitment\n"
            "is in the wallet or the mempool.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. plan       (string, required) plan id from pstbprepare\n"
            "2. outpoint   (string, optional) the funded commitment \"txid:vout\". Default: the oldest\n"
            "              commitment that is ready, else the oldest confirmed one (see listpstbplans fundings)\n"
            "3. options    (object, optional)\n"
            "   \"replace\": bool, default false. Replace a waiting sweep of this plan that uses another,\n"
            "              smaller commitment: the new sweep pays a higher fee. It must be valid now.\n"
            "   \"allow_incomplete\": bool, default false. Sign although other coins of the same legacy keys\n"
            "              are not covered by a funded plan, or the wallet cannot tell. The sweep shows the key.\n"
            "   \"allow_high_fee\": bool, default false. Allow a fee above -maxtxfee.\n"
            "Migration safety (default): refused before signing if a coin of the plan's legacy keys is in no\n"
            "active plan, is only in plans without a confirmed commitment, or coverage is unknown.\n"
            "\nResult: {hex, txid, fee, funding, ready (valid for the next block on this chain), coverage,\n"
            "         allow_incomplete}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool replace = false, allowIncomplete = false, allowHighFee = false;
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        const UniValue& o = request.params[2].get_obj();
        for (const std::string& k : o.getKeys())
            if (k != "replace" && k != "allow_incomplete" && k != "allow_high_fee")
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
        if (!find_value(o, "replace").isNull()) replace = find_value(o, "replace").get_bool();
        allowIncomplete = find_value(o, "allow_incomplete").isTrue();
        allowHighFee = find_value(o, "allow_high_fee").isTrue();
    }
    const uint256 id = ParsePlanId(request.params[0]);
    const COutPoint p = FundingParam(request, 1, id, false);
    bool ready = false;
    CAmount fee = 0;
    UniValue coverage(UniValue::VOBJ);
    const CMutableTransaction tx = ReleasePSTB(id, p, fee, ready, replace, allowIncomplete, allowHighFee, &coverage);
    UniValue out = Signed(tx, ready);
    out.pushKV("fee", ValueFromAmount(fee));
    out.pushKV("funding", Text(p));
    out.pushKV("coverage", coverage);
    out.pushKV("allow_incomplete", allowIncomplete);
    return out;
}

UniValue pstbrefund(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw std::runtime_error(
            "pstbrefund \"plan\" \"txid:vout\"|null fee ( {\"allow_high_fee\":bool} )\n"
            "\nSign the delayed refund of an unused PSTB commitment with the plan's migration key.\n"
            "The refund pays to that key's own P2MR address. Not broadcast. Each commitment has its\n"
            "own refund height (height + 30 N); a sweep with one commitment does not end the refund\n"
            "of the others.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. plan       (string, required) plan id\n"
            "2. outpoint   (string or null, required) the commitment \"txid:vout\"; null: the oldest\n"
            "              refundable one, else the oldest confirmed unspent one\n"
            "3. fee        (numeric, required) at most -maxtxfee unless allow_high_fee\n"
            "4. options    (object, optional) allow_high_fee: allow a fee above -maxtxfee\n"
            "\nResult: {hex, txid, funding, ready (valid for the next block on this chain)}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    bool ready = false, allowHighFee = false;
    if (request.params.size() > 3 && !request.params[3].isNull()) {
        const UniValue& o = request.params[3].get_obj();
        for (const std::string& k : o.getKeys())
            if (k != "allow_high_fee") throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
        allowHighFee = find_value(o, "allow_high_fee").isTrue();
    }
    const uint256 id = ParsePlanId(request.params[0]);
    const COutPoint p = FundingParam(request, 1, id, true);
    const CMutableTransaction tx = RefundPSTB(id, p, AmountFromValue(request.params[2]), ready, allowHighFee);
    UniValue out = Signed(tx, ready);
    out.pushKV("funding", Text(p));
    return out;
}

UniValue listpstbplans(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            std::string("listpstbplans\n"
            "\nList the wallet's PSTB plans with the funding this wallet knows about.\n"
            "\nResult: [{plan, address, amount, locktime, inputs, input_total, output_value, migration_root,\n"
            "          migration_address, stateful, stateful_remaining, status, funding, funding_height, fundings}]\n"
            "status: open (waiting for funding), funded (release not valid yet), ready (the release is\n"
            "valid in the next block), pending (a spend of the legacy coins waits in the mempool), released\n"
            "(the plan's sweep confirmed), cancelled (a legacy coin was spent by another transaction, also\n"
            "by the sweep of another plan) or refunded (the commitment went back to the migration key; the\n"
            "legacy coins are unlocked; refund and refund_amount show the refund output).\n"
            "funding is the oldest unspent commitment; it is also found when someone else paid the\n"
            "commitment address.\n") + FUNDING_HELP);
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue result(UniValue::VARR);
    for (const PSTBPlanInfo& info : ListPSTBPlans()) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("plan", HexStr(info.id.begin(), info.id.end()));
        o.pushKV("address", EncodeAddress(info.root));
        o.pushKV("amount", ValueFromAmount(info.amount));
        o.pushKV("locktime", (int64_t)info.locktime);
        UniValue ins(UniValue::VARR);
        for (const COutPoint& p : info.inputs) ins.push_back(Text(p));
        o.pushKV("inputs", ins);
        o.pushKV("input_total", ValueFromAmount(info.inputTotal));
        o.pushKV("output_value", ValueFromAmount(info.outputValue));
        o.pushKV("migration_root", HexStr(info.migrationRoot.begin(), info.migrationRoot.end()));
        o.pushKV("migration_address", EncodeAddress(info.migrationRoot));
        o.pushKV("stateful", info.stateful);
        Entry migration;
        if (info.stateful && LoadEntry(info.migrationRoot, migration)) o.pushKV("stateful_remaining", StatefulRemaining(migration));
        o.pushKV("status", PSTBStatus(info));
        COutPoint funding, refund;
        int height = 0;
        CAmount refundValue = 0;
        if (FindPSTBFunding(info, funding, height)) {
            o.pushKV("funding", Text(funding));
            o.pushKV("funding_height", height);
        } else if (GetPSTBState(info) == PSTBState::REFUNDED && FindPSTBRefund(info, refund, refundValue)) {
            o.pushKV("refund", Text(refund));
            o.pushKV("refund_amount", ValueFromAmount(refundValue));
        }
        UniValue fundings(UniValue::VARR);
        for (const PSTBFunding& f : ListPSTBFundings(info)) fundings.push_back(FundingJSON(f));
        o.pushKV("fundings", fundings);
        result.push_back(o);
    }
    return result;
}

const CRPCCommand commands[] = {
    {"wallet", "pstbprepare", &pstbprepare, false, {"inputs", "commitment", "options", "migration_address"}},
    {"wallet", "pstbrelease", &pstbrelease, false, {"plan", "outpoint", "options"}},
    {"wallet", "pstbrefund", &pstbrefund, false, {"plan", "outpoint", "fee", "options"}},
    {"wallet", "listpstbplans", &listpstbplans, false, {}},
};
} // namespace

void RegisterPSTBCPFPRPCCommands(CRPCTable& t); // wallet/pstbcpfp.cpp

void RegisterPSTBRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
    RegisterPSTBCPFPRPCCommands(t);
    EnablePSTB();
    AddLoadHook(RelockPSTB);
    AddWatchSource(PlanRoots);
    SetOutputRule(NoLegacyOutputs);
    SetInputRule(NoLegacyInputs);
    lkmswallet::RegisterLKMSRPCCommands(t);
}
} // namespace dipwallet
