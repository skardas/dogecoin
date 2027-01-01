// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Legacy Key Migration Safety in the Core wallet. The pure rules are in
// lkms.cpp; this file collects the wallet's facts, keeps the local records
// (groups, exposure, cancelled plans, imports without a rescan) and adds the
// RPCs. Nothing here changes what a node accepts.
#include "wallet/lkmswallet.h"

#include "base58.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "core_io.h"
#include "dipflags.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "script/script.h"
#include "script/standard.h"
#include "txmempool.h"
#include "util.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/db.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"
#include "wallet/pstbwallet.h"
#include "wallet/wallet.h"

#include "dip.h"

#include <univalue.h>

#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <memory>
#include <set>

#include <boost/bind.hpp>

bool EnsureWalletIsAvailable(bool avoidException);
void EnsureWalletIsUnlocked();
std::string HelpRequiringPassphrase();

namespace lkmswallet {

namespace {
// Plan ids are shown in stored byte order, as listpstbplans shows them.
std::string PlanText(const uint256& id) { return HexStr(id.begin(), id.end()); }
} // namespace

const char* INCOMPLETE_WARNING =
    "This migration does not cover all known coins controlled by the same legacy key. "
    "Releasing it may expose the remaining coins.";

typedef std::vector<unsigned char> Bytes;

// --- key identity and batch limits (no locks) ------------------------------

std::string KeyIdOf(const CPubKey& pub)
{
    if (!pub.IsValid()) return std::string();
    if (pub.IsCompressed()) return HexStr(pub.begin(), pub.end());
    // 04 || X || Y -> (02 | parity of Y) || X
    Bytes c(33);
    c[0] = 0x02 | (pub[64] & 1);
    std::copy(pub.begin() + 1, pub.begin() + 33, c.begin() + 1);
    return HexStr(c.begin(), c.end());
}

namespace {
bool OtherForm(const CPubKey& pub, CPubKey& other)
{
    if (!pub.IsValid()) return false;
    if (pub.IsCompressed()) {
        other = pub;
        return other.Decompress();
    }
    Bytes c(33);
    c[0] = 0x02 | (pub[64] & 1);
    std::copy(pub.begin() + 1, pub.begin() + 33, c.begin() + 1);
    other = CPubKey(c.begin(), c.end());
    return other.IsFullyValid();
}

// The valid SHRINCS signature size at `depth` (stateful) or stateless, found
// with the node's own cost function.
size_t ReleaseSigSize(bool stateful, unsigned depth, int64_t& cost)
{
    Bytes sig(8000, 0);
    sig[0] = stateful ? (unsigned char)(255 - depth) : 255;
    for (size_t size = 1; size < sig.size(); ++size) {
        const int c = dip::Shrincs(sig.data(), size);
        if (c) {
            cost = c;
            return size;
        }
    }
    cost = 0;
    return 0;
}

CScriptWitness ReleaseWitness(bool stateful, unsigned depth)
{
    int64_t cost;
    CScriptWitness w;
    w.stack = {Bytes(ReleaseSigSize(stateful, depth, cost), 0), Bytes(dip::pstb::BODY_SIZE, 0), Bytes{0xd7}};
    return w;
}

// A legacy input with a worst-case 0x81 signature (72-byte DER + hash type).
CTxIn WorstLegacyInput(bool uncompressed, uint32_t n)
{
    CTxIn in(COutPoint(uint256S("01"), n), CScript(), 0xfffffffe);
    in.scriptSig << Bytes(73, 0x30) << Bytes(uncompressed ? 65 : 33, 0x02);
    return in;
}
} // namespace

lkms::BatchParams DeriveBatchParams(bool stateful, unsigned depth, CAmount feeRate)
{
    lkms::BatchParams p;
    // IsStandardTx refuses weight >= MAX_STANDARD_TX_WEIGHT.
    p.maxWeight = MAX_STANDARD_TX_WEIGHT - 1;
    p.maxCost = dip::MAX_TX_COST;
    ReleaseSigSize(stateful, depth, p.releaseCost);
    const CScriptWitness w = ReleaseWitness(stateful, depth);
    p.releaseWitnessBytes = ::GetSerializeSize(w.stack, SER_NETWORK, PROTOCOL_VERSION);
    p.maxSigopsCost = MAX_STANDARD_TX_SIGOPS_COST;
    const CTxIn c = WorstLegacyInput(false, 0), u = WorstLegacyInput(true, 0);
    p.inputSigopsCost = c.scriptSig.GetSigOpCount(false) * WITNESS_SCALE_FACTOR;
    p.inputBytesCompressed = ::GetSerializeSize(c, SER_NETWORK, PROTOCOL_VERSION);
    p.inputBytesUncompressed = ::GetSerializeSize(u, SER_NETWORK, PROTOCOL_VERSION);
    p.feeRate = feeRate;
    p.minCommitment = RECOMMENDED_MIN_TX_FEE;
    // The refund must leave an output that peers relay without extra fee.
    p.dust = nDustLimit;
    return p;
}

CMutableTransaction WorstCaseSweep(size_t inputs, size_t uncompressed, bool stateful, unsigned depth)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 129;
    for (size_t i = 0; i < inputs; ++i) tx.vin.push_back(WorstLegacyInput(i < uncompressed, i));
    tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0), CScript(), 10));
    tx.vin.back().scriptWitness = ReleaseWitness(stateful, depth);
    tx.vout.push_back(CTxOut(COIN, CScript() << OP_2 << Bytes(32, 1)));
    return tx;
}

// --- local records -----------------------------------------------------------
namespace {
const char EXPOSURE[] = "lkmsexpo", PLANMETA[] = "lkmsplan", GROUP[] = "lkmsgroup", NOSCAN[] = "lkmsnoscan";

struct ExposureRecord {
    int32_t version = 1;
    uint256 txid;
    std::string kind;
    int64_t time = 0;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(txid);
        READWRITE(kind);
        READWRITE(time);
    }
};

struct PlanMeta {
    int32_t version = 1;
    bool cancelled = false;
    std::string group;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(cancelled);
        READWRITE(group);
    }
};

struct BatchRecord {
    int32_t version = 1;
    uint256 plan;
    CAmount estFee = 0;
    bool hasChosen = false;
    COutPoint chosen;           // the user's funding choice
    std::string signedHex;      // the last signed sweep, sent again as is
    COutPoint signedFunding;
    std::string broadcast;      // "", "sent", or "rejected: <reason>"
    bool sweepSeenConfirmed = false;
    std::vector<COutPoint> fundingsSeenConfirmed;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(plan);
        READWRITE(estFee);
        READWRITE(hasChosen);
        READWRITE(chosen);
        READWRITE(signedHex);
        READWRITE(signedFunding);
        READWRITE(broadcast);
        READWRITE(sweepSeenConfirmed);
        READWRITE(fundingsSeenConfirmed);
    }
};

struct GroupRecord {
    int32_t version = 1;
    std::string id;
    uint256 migrationRoot;
    bool stateful = false;
    bool sizedForStateful = false;
    std::vector<std::string> keys;
    std::vector<BatchRecord> batches;
    std::vector<std::pair<COutPoint, std::string> > exclusions;
    CAmount maxFee = 0;         // 0: only -maxtxfee
    CAmount feeRate = 0;
    bool cancelled = false;
    int32_t createdHeight = 0;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(id);
        READWRITE(migrationRoot);
        READWRITE(stateful);
        READWRITE(sizedForStateful);
        READWRITE(keys);
        READWRITE(batches);
        READWRITE(exclusions);
        READWRITE(maxFee);
        READWRITE(feeRate);
        READWRITE(cancelled);
        READWRITE(createdHeight);
    }
};

class LkmsDB : public CDB
{
public:
    LkmsDB() : CDB(GetArg("-wallet", DEFAULT_WALLET_DAT), "r+", true) {}
    template <typename K, typename V>
    bool Put(const char* type, const K& key, const V& value) { return Write(std::make_pair(std::string(type), key), value); }
    template <typename K, typename V>
    bool Get(const char* type, const K& key, V& value) { return Read(std::make_pair(std::string(type), key), value); }
    template <typename K>
    bool Del(const char* type, const K& key) { return Erase(std::make_pair(std::string(type), key)); }
    template <typename K, typename V>
    std::vector<std::pair<K, V> > All(const char* want)
    {
        std::vector<std::pair<K, V> > out;
        Dbc* cursor = GetCursor();
        if (!cursor) return out;
        while (true) {
            CDataStream key(SER_DISK, CLIENT_VERSION), value(SER_DISK, CLIENT_VERSION);
            if (ReadAtCursor(cursor, key, value) != 0) break;
            std::string type;
            key >> type;
            if (type != want) continue;
            K k;
            V v;
            key >> k;
            value >> v;
            if (v.version >= 1) out.push_back(std::make_pair(k, v));
        }
        cursor->close();
        return out;
    }
};

struct NoScan {
    int32_t version = 1;
    int64_t time = 0;
    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(time);
    }
};

// In-memory copies, loaded with the wallet and written through.
std::map<std::string, ExposureRecord> exposures;   // key_id -> first evidence
std::map<uint256, PlanMeta> planMeta;
std::map<std::string, GroupRecord> groups;
std::map<uint160, NoScan> noScan;                  // hash160 of imports without a rescan
std::atomic<uint64_t> changes{0};                  // wallet transactions changed
uint64_t localChanges = 0;                         // plans, groups, cancels

void LoadRecords()
{
    LkmsDB db;
    exposures.clear();
    planMeta.clear();
    groups.clear();
    noScan.clear();
    for (const auto& x : db.All<std::string, ExposureRecord>(EXPOSURE)) exposures[x.first] = x.second;
    for (const auto& x : db.All<uint256, PlanMeta>(PLANMETA)) planMeta[x.first] = x.second;
    for (const auto& x : db.All<std::string, GroupRecord>(GROUP)) groups[x.first] = x.second;
    for (const auto& x : db.All<uint160, NoScan>(NOSCAN)) noScan[x.first] = x.second;
    ++localChanges;
}

void SaveGroup(const GroupRecord& g)
{
    groups[g.id] = g;
    ++localChanges;
    LkmsDB db;
    if (!db.Put(GROUP, g.id, g)) throw JSONRPCError(RPC_WALLET_ERROR, "Could not write wallet.dat");
}

void SavePlanMeta(const uint256& id, const PlanMeta& m)
{
    planMeta[id] = m;
    ++localChanges;
    LkmsDB db;
    if (!db.Put(PLANMETA, id, m)) throw JSONRPCError(RPC_WALLET_ERROR, "Could not write wallet.dat");
}

void RecordExposure(const std::string& keyId, const uint256& txid, const std::string& kind)
{
    if (keyId.empty() || exposures.count(keyId)) return; // the first evidence stays
    ExposureRecord r;
    r.txid = txid;
    r.kind = kind;
    r.time = GetTime();
    exposures[keyId] = r;
    LkmsDB db;
    if (!db.Put(EXPOSURE, keyId, r)) LogPrintf("lkms: cannot write exposure evidence for %s\n", keyId);
}

void OnTransactionChanged(CWallet*, const uint256&, ChangeType) { ++changes; }

// --- keys of the wallet ------------------------------------------------------
struct KeyInfo {
    std::string ref;            // key_id, or "addr:<address>"
    bool pubkeyKnown = false;
    CPubKey compressed, uncompressed;
    std::vector<uint160> hashes; // both P2PKH hashes, or the one known
    std::vector<std::string> addresses;
};

bool P2PKHHash(const CScript& script, uint160& hash)
{
    if (!dip::Legacy(script)) return false;
    hash = uint160(Bytes(script.begin() + 3, script.begin() + 23));
    return true;
}

// Cached wallet index: P2PKH hash -> wallet outputs, rebuilt when the wallet's
// transactions, the tip or the local records change. One pass over the
// wallet, never over the chain or the UTXO set.
struct Index {
    uint64_t changes = ~0ULL, local = ~0ULL;
    uint256 tip;
    size_t walletSize = 0;
    std::map<uint160, std::vector<COutPoint> > byHash;
    // Migration lock: outpoint -> active plans; protected P2PKH hashes.
    std::map<COutPoint, std::set<uint256> > locked;
    std::set<uint160> protectedHashes;
    std::vector<dipwallet::PSTBPlanInfo> plans;
    std::map<uint256, size_t> planIndex;              // plan id -> index in plans
    std::set<uint256> activePlans;
    // Public keys shown by the scriptSigs of wallet transactions, by key hash
    // (one pass over the wallet, so KeyFor never scans it per key).
    std::map<uint160, CPubKey> revealed;
};
Index cache;

bool KeyFor(const uint160& hash, KeyInfo& k);

void Rebuild()
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    const uint256 tip = chainActive.Tip() ? chainActive.Tip()->GetBlockHash() : uint256();
    if (cache.changes == changes.load() && cache.local == localChanges && cache.tip == tip &&
        cache.walletSize == pwalletMain->mapWallet.size())
        return;
    Index next;
    next.changes = changes.load();
    next.local = localChanges;
    next.tip = tip;
    next.walletSize = pwalletMain->mapWallet.size();
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        for (unsigned i = 0; i < wtx.tx->vout.size(); ++i) {
            uint160 h;
            if (P2PKHHash(wtx.tx->vout[i].scriptPubKey, h)) next.byHash[h].push_back(COutPoint(item.first, i));
        }
        for (const CTxIn& in : wtx.tx->vin) {
            CScript::const_iterator pc = in.scriptSig.begin();
            opcodetype op;
            Bytes data, last;
            bool ok = true;
            while (pc < in.scriptSig.end())
                if (!in.scriptSig.GetOp(pc, op, data)) { ok = false; break; } else last = data;
            if (!ok || (last.size() != 33 && last.size() != 65)) continue;
            CPubKey pub(last.begin(), last.end());
            if (pub.IsValid()) next.revealed.emplace(uint160(pub.GetID()), pub);
        }
    }
    next.plans = dipwallet::LoadPSTBPlans();
    for (size_t i = 0; i < next.plans.size(); ++i) next.planIndex[next.plans[i].id] = i;
    for (const dipwallet::PSTBPlanInfo& p : next.plans) {
        if (IsPlanCancelled(p.id)) continue;
        const dipwallet::PSTBState s = dipwallet::GetPSTBState(p);
        if (s != dipwallet::PSTBState::OPEN && s != dipwallet::PSTBState::PENDING) continue;
        next.activePlans.insert(p.id);
        for (const COutPoint& o : p.inputs) next.locked[o].insert(p.id);
    }
    cache = next;
    // The keys of locked coins are protected: a normal spend of any of
    // their coins would show the public key.
    std::set<uint160> hashes, done;
    for (const auto& l : cache.locked) {
        auto it = pwalletMain->mapWallet.find(l.first.hash);
        if (it == pwalletMain->mapWallet.end() || l.first.n >= it->second.tx->vout.size()) continue;
        uint160 h;
        if (!P2PKHHash(it->second.tx->vout[l.first.n].scriptPubKey, h)) continue;
        if (!done.insert(h).second) continue; // one key lookup per address
        KeyInfo k;
        KeyFor(h, k);
        hashes.insert(k.hashes.begin(), k.hashes.end());
    }
    cache.protectedHashes = hashes;
}

bool KeyFor(const uint160& hash, KeyInfo& k)
{
    CPubKey pub;
    bool known = pwalletMain->GetPubKey(CKeyID(hash), pub);
    if (!known) {
        // A public key shown on chain by a wallet transaction (indexed by Rebuild).
        Rebuild();
        auto it = cache.revealed.find(hash);
        if (it != cache.revealed.end()) {
            pub = it->second;
            known = true;
        }
    }
    k = KeyInfo();
    if (!known) {
        const std::string address = CBitcoinAddress(CKeyID(hash)).ToString();
        k.ref = "addr:" + address;
        k.hashes = {hash};
        k.addresses = {address};
        return false;
    }
    CPubKey other;
    OtherForm(pub, other);
    k.compressed = pub.IsCompressed() ? pub : other;
    k.uncompressed = pub.IsCompressed() ? other : pub;
    k.pubkeyKnown = true;
    k.ref = KeyIdOf(pub);
    k.hashes = {uint160(k.compressed.GetID()), uint160(k.uncompressed.GetID())};
    k.addresses = {CBitcoinAddress(k.compressed.GetID()).ToString(), CBitcoinAddress(k.uncompressed.GetID()).ToString()};
    return true;
}

// A key from a seed: "txid:vout" of a P2PKH output, a P2PKH address or a key_id.
bool KeyFromSeed(const std::string& seed, KeyInfo& k, COutPoint* outpoint)
{
    const size_t colon = seed.find(':');
    if (colon != std::string::npos && colon == 64) {
        int32_t n;
        if (!ParseInt32(seed.substr(65), &n) || n < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid outpoint " + seed);
        const COutPoint p(uint256S(seed.substr(0, 64)), n);
        auto it = pwalletMain->mapWallet.find(p.hash);
        if (it == pwalletMain->mapWallet.end() || p.n >= it->second.tx->vout.size())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Not a coin of this wallet: " + seed);
        uint160 h;
        if (!P2PKHHash(it->second.tx->vout[p.n].scriptPubKey, h))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Not an exact P2PKH coin: " + seed);
        if (outpoint) *outpoint = p;
        KeyFor(h, k);
        return true;
    }
    if (seed.size() == 66 && IsHex(seed)) {
        const Bytes b = ParseHex(seed);
        CPubKey pub(b.begin(), b.end());
        if (!pub.IsFullyValid()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid key_id " + seed);
        KeyFor(uint160(pub.GetID()), k);
        if (!k.pubkeyKnown) {
            CPubKey other;
            OtherForm(pub, other);
            k.compressed = pub;
            k.uncompressed = other;
            k.pubkeyKnown = true;
            k.ref = KeyIdOf(pub);
            k.hashes = {uint160(pub.GetID()), uint160(other.GetID())};
            k.addresses = {CBitcoinAddress(pub.GetID()).ToString(), CBitcoinAddress(other.GetID()).ToString()};
        }
        return true;
    }
    CBitcoinAddress address(seed);
    CKeyID id;
    if (!address.IsValid() || !address.GetKeyID(id))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected \"txid:vout\", a P2PKH address or a key_id: " + seed);
    KeyFor(uint160(id), k);
    return true;
}

// --- facts -------------------------------------------------------------------
int CoinbaseMaturity() { return Params().GetConsensus(chainActive.Height() + 1).nCoinbaseMaturity; }

lkms::Facts WalletFacts(const std::vector<KeyInfo>& keys)
{
    lkms::Facts f;
    f.synced = !IsInitialBlockDownload() && !fImporting && !fReindex;
    f.scanComplete = true;
    for (const KeyInfo& k : keys)
        for (const uint160& h : k.hashes)
            if (noScan.count(h)) f.scanComplete = false;
    f.prunedHistory = false;
    if (fPruneMode && chainActive.Tip()) {
        // Blocks below the wallet birth may be gone: coins or spends there are unknown.
        // The oldest key creation time, with the wallet's own two hour margin.
        int64_t oldest = std::numeric_limits<int64_t>::max();
        for (const auto& m : pwalletMain->mapKeyMetadata)
            if (m.second.nCreateTime > 0) oldest = std::min(oldest, m.second.nCreateTime);
        if (oldest == std::numeric_limits<int64_t>::max()) oldest = 0;
        const int64_t birth = std::max<int64_t>(0, oldest - 2 * 60 * 60);
        const CBlockIndex* first = chainActive.FindEarliestAtLeast(birth);
        if (!first) first = chainActive.Genesis();
        for (const CBlockIndex* p = first; p && p->nHeight <= std::min(first->nHeight + 1, chainActive.Height()); p = chainActive.Next(p))
            if (!(p->nStatus & BLOCK_HAVE_DATA)) f.prunedHistory = true;
        if (first && !(first->nStatus & BLOCK_HAVE_DATA)) f.prunedHistory = true;
    }
    return f;
}

lkms::Chain ChainFacts()
{
    lkms::Chain c;
    c.tip = chainActive.Height();
    c.activationHeight = PSTBHeight();
    c.commitHeight = PSTBCommitHeight();
    c.delay = DipDelay();
    c.refundDelay = RefundDelay();
    c.coinbaseMaturity = CoinbaseMaturity();
    return c;
}

CTransactionRef MempoolSpender(const COutPoint& p)
{
    LOCK(mempool.cs);
    auto it = mempool.mapNextTx.find(p);
    if (it == mempool.mapNextTx.end()) return CTransactionRef();
    return mempool.get(it->second->GetHash());
}

// Every known wallet P2PKH output of the key that is not spent in the chain.
void CoinsOfKey(const KeyInfo& k, std::vector<lkms::Coin>& out)
{
    const int tip = chainActive.Height();
    std::set<COutPoint> seen;
    for (size_t form = 0; form < k.hashes.size(); ++form) {
        auto list = cache.byHash.find(k.hashes[form]);
        if (list == cache.byHash.end()) continue;
        for (const COutPoint& p : list->second) {
            if (!seen.insert(p).second) continue;
            const CWalletTx& wtx = pwalletMain->mapWallet.at(p.hash);
            const CTxOut& txout = wtx.tx->vout[p.n];
            const isminetype mine = pwalletMain->IsMine(txout);
            if (mine == ISMINE_NO) continue;
            lkms::Coin c;
            c.outpoint = p;
            c.key = k.ref;
            c.form = k.pubkeyKnown && form == 1 ? lkms::Form::UNCOMPRESSED : lkms::Form::COMPRESSED;
            c.value = txout.nValue;
            c.coinbase = wtx.IsCoinBase();
            c.watchOnly = !(mine & ISMINE_SPENDABLE);
            c.signer = c.watchOnly ? lkms::Signer::NONE : lkms::Signer::WALLET;
            const int depth = wtx.GetDepthInMainChain();
            if (depth < 0 || (depth == 0 && !wtx.InMempool())) {
                if (pwalletMain->IsSpent(p.hash, p.n)) continue;
                c.conflicted = true;
                out.push_back(c);
                continue;
            }
            if (depth > 0) {
                const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
                if (!coins || !coins->IsAvailable(p.n)) continue; // spent in the chain
                c.height = tip - depth + 1;
            } else {
                c.pending = lkms::Pending::RECEIVE;
            }
            if (MempoolSpender(p)) c.pending = lkms::Pending::SPEND;
            c.userLocked = pwalletMain->IsLockedCoin(p.hash, p.n) && !cache.locked.count(p);
            out.push_back(c);
        }
    }
}

lkms::Key ModelKey(const KeyInfo& k, const lkms::Facts& facts)
{
    lkms::Key m;
    m.ref = k.ref;
    m.addresses = k.addresses;
    m.pubkeyKnown = k.pubkeyKnown;
    m.historyComplete = facts.scanComplete;
    auto e = exposures.find(k.ref);
    if (e != exposures.end()) m.evidence.push_back({e->second.txid, e->second.kind});
    return m;
}

// Scan the wallet's transactions and the mempool for scriptSigs that show one
// of these keys, and record new evidence. Evidence is never removed.
void UpdateExposure(const std::vector<KeyInfo>& keys)
{
    std::map<Bytes, std::string> wanted;
    for (const KeyInfo& k : keys) {
        if (!k.pubkeyKnown || exposures.count(k.ref)) continue;
        wanted[Bytes(k.compressed.begin(), k.compressed.end())] = k.ref;
        wanted[Bytes(k.uncompressed.begin(), k.uncompressed.end())] = k.ref;
    }
    if (wanted.empty()) return;
    auto scan = [&](const CTransaction& tx, const std::string& kind) {
        for (const CTxIn& in : tx.vin) {
            CScript::const_iterator pc = in.scriptSig.begin();
            opcodetype op;
            Bytes data;
            while (pc < in.scriptSig.end() && in.scriptSig.GetOp(pc, op, data)) {
                if (data.size() != 33 && data.size() != 65) continue;
                auto it = wanted.find(data);
                if (it != wanted.end()) RecordExposure(it->second, tx.GetHash(), kind);
            }
        }
    };
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        const int depth = wtx.GetDepthInMainChain();
        const bool sweep = wtx.tx->vin.size() > 1 && wtx.tx->vin.back().scriptWitness.stack.size() == 3 &&
                           wtx.tx->vin.back().scriptWitness.stack[2] == Bytes{0xd7};
        std::string kind = sweep ? "pstb_sweep" : "wallet_spend";
        if (depth < 0) kind = "conflicted";
        else if (depth == 0 && wtx.isAbandoned()) kind = "abandoned";
        else if (depth == 0 && !wtx.InMempool()) kind = "reorged_out";
        else if (depth == 0) kind = sweep ? "pstb_sweep" : "mempool";
        scan(*wtx.tx, kind);
    }
    LOCK(mempool.cs);
    for (const CTxMemPoolEntry& e : mempool.mapTx) scan(e.GetTx(), "mempool");
}

// The facts of a set of keys: coins, plans, exclusions.
lkms::Input BuildInput(const std::vector<KeyInfo>& keys)
{
    Rebuild();
    UpdateExposure(keys);
    lkms::Input in;
    in.chain = ChainFacts();
    in.facts = WalletFacts(keys);
    for (const KeyInfo& k : keys) {
        in.keys.push_back(ModelKey(k, in.facts));
        CoinsOfKey(k, in.coins);
    }
    for (const dipwallet::PSTBPlanInfo& p : cache.plans)
        in.plans.push_back({PlanText(p.id), p.inputs, cache.activePlans.count(p.id) > 0});
    return in;
}

std::vector<KeyInfo> KeysOfOutpoints(const std::vector<COutPoint>& ops)
{
    std::vector<KeyInfo> keys;
    std::set<std::string> seen;
    for (const COutPoint& p : ops) {
        auto it = pwalletMain->mapWallet.find(p.hash);
        if (it == pwalletMain->mapWallet.end() || p.n >= it->second.tx->vout.size()) continue;
        uint160 h;
        if (!P2PKHHash(it->second.tx->vout[p.n].scriptPubKey, h)) continue;
        KeyInfo k;
        KeyFor(h, k);
        if (seen.insert(k.ref).second) keys.push_back(k);
    }
    return keys;
}

std::vector<lkms::Coin> CoinsByOutpoint(const lkms::Input& in, const std::vector<COutPoint>& ops)
{
    std::map<COutPoint, const lkms::Coin*> all;
    for (const lkms::Coin& c : in.coins) all[c.outpoint] = &c;
    std::vector<lkms::Coin> out;
    for (const COutPoint& o : ops) {
        auto it = all.find(o);
        if (it != all.end()) out.push_back(*it->second);
    }
    return out;
}

const dipwallet::PSTBPlanInfo* CachedPlan(const uint256& id)
{
    auto it = cache.planIndex.find(id);
    return it == cache.planIndex.end() ? nullptr : &cache.plans[it->second];
}

lkms::Batch ModelBatch(const dipwallet::PSTBPlanInfo& plan, const BatchRecord* rec)
{
    lkms::Batch b;
    b.planId = PlanText(plan.id);
    b.outputValue = plan.outputValue;
    for (const dipwallet::PSTBFunding& f : dipwallet::ListPSTBFundings(plan)) {
        lkms::Funding m;
        m.outpoint = f.outpoint;
        m.amount = f.amount;
        m.height = f.height;
        switch (f.state) {
        case dipwallet::PSTBFundingState::SWEEP_PENDING: m.state = lkms::FundingState::PENDING_SWEEP; break;
        case dipwallet::PSTBFundingState::REFUND_PENDING: m.state = lkms::FundingState::PENDING_REFUND; break;
        case dipwallet::PSTBFundingState::SWEPT: m.state = lkms::FundingState::SPENT_SWEEP; break;
        case dipwallet::PSTBFundingState::REFUNDED: m.state = lkms::FundingState::SPENT_REFUND; break;
        case dipwallet::PSTBFundingState::SPENT: m.state = lkms::FundingState::SPENT_OTHER; break;
        default: m.state = lkms::FundingState::UNSPENT;
        }
        m.chosen = rec && rec->hasChosen && rec->chosen == f.outpoint;
        b.fundings.push_back(m);
    }
    const dipwallet::PSTBState s = dipwallet::GetPSTBState(plan);
    if (s == dipwallet::PSTBState::RELEASED) b.sweep = lkms::Sweep::CONFIRMED;
    else if (s == dipwallet::PSTBState::PENDING) {
        // Pending: is the waiting spend this plan's sweep?
        const CTransactionRef spender = MempoolSpender(plan.inputs.front());
        if (spender && dipwallet::IsPSTBSweepOf(plan, *spender)) b.sweep = lkms::Sweep::MEMPOOL;
        else b.legacySpentElsewhere = true;
    } else if (s == dipwallet::PSTBState::CANCELLED && !IsPlanCancelled(plan.id)) {
        b.legacySpentElsewhere = true;
    }
    if (rec && !rec->signedHex.empty() && b.sweep == lkms::Sweep::NONE) {
        CMutableTransaction tx;
        if (DecodeHexTx(tx, rec->signedHex)) {
            auto it = pwalletMain->mapWallet.find(tx.GetHash());
            if (it != pwalletMain->mapWallet.end() && it->second.GetDepthInMainChain() < 0) b.sweep = lkms::Sweep::CONFLICTED;
        }
    }
    b.templateValid = !plan.inputs.empty();
    return b;
}
} // namespace

// --- migration lock and the coin filter --------------------------------------

bool IsPlanCancelled(const uint256& planId)
{
    auto it = planMeta.find(planId);
    return it != planMeta.end() && it->second.cancelled;
}

bool IsMigrationLocked(const COutPoint& p)
{
    if (!pwalletMain) return false;
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    Rebuild();
    return cache.locked.count(p) > 0;
}

bool IsProtectedScript(const CScript& script)
{
    uint160 h;
    if (!pwalletMain || !P2PKHHash(script, h)) return false;
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    Rebuild();
    return cache.protectedHashes.count(h) > 0;
}

std::string ProtectedKeyMessage(const CScript& script)
{
    if (!IsProtectedScript(script)) return std::string();
    return "This coin belongs to a legacy key that a PSTB migration protects. A normal spend would show the key "
           "and expose the coins in the migration. Add it to the migration (preparepstbgroup), or pay from "
           "post-quantum (P2MR) coins or let a sponsor pay.";
}

namespace {
int CoinFilter(const COutPoint& p, const CScript& script)
{
    if (IsMigrationLocked(p)) return 2;   // skip
    if (IsProtectedScript(script)) return 1; // show, but not spendable
    return 0;
}

void OnLoad()
{
    LOCK2(cs_main, pwalletMain->cs_wallet);
    LoadRecords();
    pwalletMain->NotifyTransactionChanged.connect(boost::bind(&OnTransactionChanged, _1, _2, _3));
    Rebuild();
    // Cancelled plans keep their coins free after a restart.
    for (const auto& m : planMeta)
        if (m.second.cancelled)
            if (const dipwallet::PSTBPlanInfo* p = CachedPlan(m.first))
                for (const COutPoint& o : p->inputs)
                    if (!cache.locked.count(o)) pwalletMain->UnlockCoin(o);
}

void OnImport(const CScript& script, bool rescanned)
{
    uint160 h;
    if (!P2PKHHash(script, h)) {
        txnouttype type;
        std::vector<CTxDestination> dests;
        int required;
        if (!ExtractDestinations(script, type, dests, required)) return;
        for (const CTxDestination& d : dests)
            if (const CKeyID* id = boost::get<CKeyID>(&d)) OnImport(GetScriptForDestination(*id), rescanned);
        return;
    }
    if (!pwalletMain || pwalletMain->strWalletFile.empty()) return;
    LkmsDB db;
    if (rescanned) {
        if (noScan.erase(h)) db.Del(NOSCAN, h);
        return;
    }
    NoScan n;
    n.time = GetTime();
    noScan[h] = n;
    db.Put(NOSCAN, h, n);
}

void OnFullRescan()
{
    // Also at startup (-rescan), before OnLoad read the records.
    // Called only for a wallet with a file (CWallet::fFileBacked), also at
    // startup before pwalletMain is set.
    noScan.clear();
    ++localChanges;
    try {
        LkmsDB db;
        for (const auto& n : db.All<uint160, NoScan>(NOSCAN)) db.Del(NOSCAN, n.first);
    } catch (const std::exception& e) {
        LogPrintf("LKMS: could not clear import marks: %s\n", e.what());
    }
}
} // namespace

void Invalidate() { ++localChanges; }

void NoteExposure(const CTransaction& tx, const std::string& kind)
{
    for (const CTxIn& in : tx.vin) {
        CScript::const_iterator pc = in.scriptSig.begin();
        opcodetype op;
        Bytes data, last;
        while (pc < in.scriptSig.end() && in.scriptSig.GetOp(pc, op, data)) last = data;
        if (last.size() != 33 && last.size() != 65) continue;
        CPubKey pub(last.begin(), last.end());
        if (pub.IsValid()) RecordExposure(KeyIdOf(pub), tx.GetHash(), kind);
    }
}

// --- single plans --------------------------------------------------------------
namespace {
UniValue Strings(const std::vector<std::string>& v)
{
    UniValue a(UniValue::VARR);
    for (const std::string& s : v) a.push_back(s);
    return a;
}

UniValue Outpoints(const std::vector<COutPoint>& v)
{
    UniValue a(UniValue::VARR);
    for (const COutPoint& o : v) a.push_back(lkms::OutpointText(o));
    return a;
}

UniValue KeyJSON(const lkms::KeyReport& k)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("key_id", k.keyId);
    o.pushKV("addresses", Strings(k.addresses));
    o.pushKV("coverage_status", k.coverage);
    o.pushKV("exposure_status", k.exposure);
    if (k.exposure == "no_known_exposure")
        o.pushKV("exposure_note", "No known exposure in the history this wallet has.");
    o.pushKV("first_exposed_txid", k.hasFirstExposed ? UniValue(k.firstExposed.GetHex()) : NullUniValue);
    o.pushKV("total_utxos", k.totalUtxos);
    o.pushKV("total_amount", ValueFromAmount(k.totalAmount));
    o.pushKV("covered_utxos", k.coveredUtxos);
    o.pushKV("covered_amount", ValueFromAmount(k.coveredAmount));
    o.pushKV("covered_by_other_plans", k.coveredByOtherPlans);
    UniValue un(UniValue::VARR);
    for (const lkms::Uncovered& u : k.uncovered) {
        UniValue x(UniValue::VOBJ);
        x.pushKV("outpoint", lkms::OutpointText(u.outpoint));
        x.pushKV("amount", ValueFromAmount(u.amount));
        x.pushKV("reason", u.reason);
        if (!u.note.empty()) x.pushKV("note", u.note);
        un.push_back(x);
    }
    o.pushKV("uncovered", un);
    o.pushKV("immature_coinbase", Outpoints(k.immatureCoinbase));
    UniValue pending(UniValue::VARR);
    for (const lkms::PendingCoin& p : k.pending) {
        UniValue x(UniValue::VOBJ);
        x.pushKV("outpoint", lkms::OutpointText(p.outpoint));
        x.pushKV("kind", p.kind);
        pending.push_back(x);
    }
    o.pushKV("pending", pending);
    o.pushKV("conflicted", Outpoints(k.conflicted));
    o.pushKV("locked_by_user", Outpoints(k.lockedByUser));
    o.pushKV("watch_only", Outpoints(k.watchOnly));
    o.pushKV("scan_complete", k.scanComplete);
    o.pushKV("unknown_reasons", Strings(k.unknownReasons));
    return o;
}

UniValue SummaryJSON(const lkms::Summary& s)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("legacy_key_count", s.legacyKeyCount);
    o.pushKV("total_utxos", s.totalUtxos);
    o.pushKV("covered_utxos", s.coveredUtxos);
    o.pushKV("uncovered_utxos", s.uncoveredUtxos);
    o.pushKV("coverage_percent", s.coveragePercent);
    o.pushKV("total_batches", s.totalBatches);
    o.pushKV("funded_batches", s.fundedBatches);
    o.pushKV("mature_batches", s.matureBatches);
    o.pushKV("ready_batches", s.readyBatches);
    o.pushKV("exposure_status", s.exposure);
    o.pushKV("coverage_status", s.coverage);
    o.pushKV("release_ready", s.releaseReady);
    o.pushKV("group_status", s.hasGroupStatus ? UniValue(s.groupStatus) : NullUniValue);
    o.pushKV("blocking_reasons", Strings(s.blockingReasons));
    return o;
}

std::string UncoveredText(const lkms::Report& rep)
{
    std::string out;
    int shown = 0;
    for (const lkms::KeyReport& k : rep.keys)
        for (const lkms::Uncovered& u : k.uncovered) {
            if (shown++ < 5) out += strprintf(" %s (%s DOGE, %s)", lkms::OutpointText(u.outpoint), FormatMoney(u.amount), u.reason);
        }
    if (shown > 5) out += strprintf(" and %d more", shown - 5);
    return out;
}

std::string UnknownText(const lkms::Report& rep)
{
    std::set<std::string> reasons;
    for (const lkms::KeyReport& k : rep.keys) reasons.insert(k.unknownReasons.begin(), k.unknownReasons.end());
    std::string out;
    for (const std::string& r : reasons) out += (out.empty() ? "" : ", ") + r;
    return out;
}
} // namespace

std::vector<COutPoint> ExpandPlanInputs(const std::vector<COutPoint>& given, bool allowIncomplete,
                                        std::vector<COutPoint>& added, UniValue* report)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    added.clear();
    const std::vector<KeyInfo> keys = KeysOfOutpoints(given);
    lkms::Input in = BuildInput(keys);
    // Plans with all the given coins are other templates of this migration:
    // they must not keep the extra coins out, so the same call gives the same plan.
    const std::set<COutPoint> givenSet(given.begin(), given.end());
    for (lkms::Plan& p : in.plans) {
        const std::set<COutPoint> ins(p.inputs.begin(), p.inputs.end());
        if (std::includes(ins.begin(), ins.end(), givenSet.begin(), givenSet.end())) p.active = false;
    }
    std::vector<COutPoint> inputs = given;
    if (!allowIncomplete) {
        for (const lkms::Coin& c : lkms::Eligible(in))
            if (!givenSet.count(c.outpoint)) {
                inputs.push_back(c.outpoint);
                added.push_back(c.outpoint);
            }
    }
    // Check the new plan's coverage as if it existed.
    lkms::Input check = BuildInput(keys);
    check.plans.push_back({"new", inputs, true});
    check.hasTargets = true;
    check.targets = {"new"};
    const lkms::Report rep = lkms::Evaluate(check);
    if (report) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("coverage_status", rep.coverage);
        o.pushKV("exposure_status", rep.exposure);
        o.pushKV("added_inputs", Outpoints(added));
        UniValue ks(UniValue::VARR);
        for (const lkms::KeyReport& k : rep.keys) ks.push_back(KeyJSON(k));
        o.pushKV("keys", ks);
        o.pushKV("allow_incomplete", allowIncomplete);
        *report = o;
    }
    if (allowIncomplete) return inputs;
    if (rep.coverage == "unknown")
        throw JSONRPCError(RPC_WALLET_ERROR, "The wallet cannot verify that this plan covers every coin of its legacy keys (" +
                                                 UnknownText(rep) + "). Use {\"allow_incomplete\":true} to make it anyway.");
    if (rep.coverage == "incomplete")
        throw JSONRPCError(RPC_WALLET_ERROR, std::string(INCOMPLETE_WARNING) + " Not covered:" + UncoveredText(rep) +
                                                 ". Unlock or add them, or use {\"allow_incomplete\":true}.");
    // All coins of the key must fit in one sweep; else use a group.
    const lkms::BatchParams p = DeriveBatchParams(false, 0, CWallet::GetRequiredFee(1000));
    std::vector<lkms::Coin> coins = CoinsByOutpoint(in, inputs);
    std::vector<lkms::PlannedBatch> parts;
    std::string error;
    if (coins.size() == inputs.size() && (!lkms::PlanBatches(coins, p, parts, error) || parts.size() > 1))
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("These legacy keys have %u coins, more than one sweep can hold. "
                                                       "Use preparepstbgroup, which splits them into batches.", inputs.size()));
    return inputs;
}

void CheckReleaseSafety(const dipwallet::PSTBPlanInfo& plan, CAmount fee, bool allowIncomplete, bool allowHighFee,
                        UniValue* report)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    if (IsPlanCancelled(plan.id))
        throw JSONRPCError(RPC_WALLET_ERROR, "This plan was cancelled. Make a new plan for its coins.");
    if (maxTxFee > 0 && fee > maxTxFee && !allowHighFee)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The sweep fee %s DOGE is higher than -maxtxfee (%s DOGE). "
                                                       "Use {\"allow_high_fee\":true} if this is intended.",
                                                       FormatMoney(fee), FormatMoney(maxTxFee)));
    const std::vector<KeyInfo> keys = KeysOfOutpoints(plan.inputs);
    lkms::Input in = BuildInput(keys);
    in.hasTargets = true;
    in.targets = {PlanText(plan.id)};
    // The plan itself counts as active while it is signed.
    for (lkms::Plan& p : in.plans)
        if (p.id == PlanText(plan.id)) p.active = true;
    const lkms::Report rep = lkms::Evaluate(in);
    // Other coins of these keys must be in another plan with a usable
    // commitment: once this sweep shows the key, they are only safe behind an
    // older commitment.
    const std::set<COutPoint> mine(plan.inputs.begin(), plan.inputs.end());
    std::vector<std::string> unfunded;
    const lkms::Chain chain = ChainFacts();
    std::set<COutPoint> safe;
    for (const dipwallet::PSTBPlanInfo& other : cache.plans) {
        if (other.id == plan.id || !cache.activePlans.count(other.id)) continue;
        lkms::Funding f;
        const std::vector<lkms::Coin> ins = CoinsByOutpoint(in, other.inputs);
        if (lkms::ChooseFunding(chain, ModelBatch(other, nullptr).fundings, ins, f)) safe.insert(other.inputs.begin(), other.inputs.end());
    }
    for (const lkms::Coin& c : in.coins) {
        if (c.conflicted || mine.count(c.outpoint) || c.pending == lkms::Pending::SPEND) continue;
        if (!safe.count(c.outpoint)) unfunded.push_back(lkms::OutpointText(c.outpoint));
    }
    if (report) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("coverage_status", rep.coverage);
        o.pushKV("exposure_status", rep.exposure);
        UniValue ks(UniValue::VARR);
        for (const lkms::KeyReport& k : rep.keys) ks.push_back(KeyJSON(k));
        o.pushKV("keys", ks);
        o.pushKV("other_coins_without_commitment", Strings(unfunded));
        o.pushKV("allow_incomplete", allowIncomplete);
        *report = o;
    }
    if (allowIncomplete) return;
    if (rep.coverage == "unknown")
        throw JSONRPCError(RPC_WALLET_ERROR, "The wallet cannot verify that this plan covers every coin of its legacy keys (" +
                                                 UnknownText(rep) + "). Releasing it may expose other coins. "
                                                 "Use {\"allow_incomplete\":true} to release anyway.");
    if (rep.coverage == "incomplete")
        throw JSONRPCError(RPC_WALLET_ERROR, std::string(INCOMPLETE_WARNING) + " Not covered:" + UncoveredText(rep) +
                                                 ". Use {\"allow_incomplete\":true} to release anyway.");
    if (!unfunded.empty())
        throw JSONRPCError(RPC_WALLET_ERROR, "Other coins of this legacy key are in plans without a confirmed commitment: " +
                                                 unfunded.front() + (unfunded.size() > 1 ? strprintf(" and %u more", unfunded.size() - 1) : "") +
                                                 ". Releasing this plan would show the key before they are protected. Fund "
                                                 "their commitments first, or use {\"allow_incomplete\":true}.");
}

void CheckRefundSafety(CAmount fee, bool allowHighFee)
{
    if (maxTxFee > 0 && fee > maxTxFee && !allowHighFee)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The refund fee %s DOGE is higher than -maxtxfee (%s DOGE).",
                                                       FormatMoney(fee), FormatMoney(maxTxFee)));
}

// --- groups ----------------------------------------------------------------------
namespace {
std::vector<KeyInfo> GroupKeys(const GroupRecord& g)
{
    std::vector<COutPoint> ops;
    for (const BatchRecord& b : g.batches)
        if (const dipwallet::PSTBPlanInfo* p = CachedPlan(b.plan)) ops.insert(ops.end(), p->inputs.begin(), p->inputs.end());
    std::vector<KeyInfo> keys = KeysOfOutpoints(ops);
    std::set<std::string> seen;
    for (const KeyInfo& k : keys) seen.insert(k.ref);
    for (const std::string& id : g.keys) {
        if (seen.count(id)) continue;
        KeyInfo k;
        if (id.compare(0, 5, "addr:") == 0) KeyFromSeed(id.substr(5), k, nullptr);
        else KeyFromSeed(id, k, nullptr);
        if (seen.insert(k.ref).second) keys.push_back(k);
    }
    return keys;
}

CAmount GroupMaxFee(const GroupRecord& g)
{
    CAmount m = maxTxFee > 0 ? maxTxFee : MAX_MONEY;
    if (g.maxFee > 0) m = std::min(m, g.maxFee);
    return m;
}

struct GroupState {
    lkms::Input input;
    lkms::Report report;
    std::vector<KeyInfo> keys;
};

// Recompute a group and remember what was confirmed, to see reorgs later.
GroupState EvaluateGroup(GroupRecord& g, bool save)
{
    Rebuild();
    GroupState st;
    st.keys = GroupKeys(g);
    st.input = BuildInput(st.keys);
    lkms::Group& grp = st.input.group;
    grp.present = true;
    grp.cancelled = g.cancelled;
    grp.stateful = g.stateful;
    grp.sizedForStateful = g.sizedForStateful;
    dipwallet::Entry migration;
    if (dipwallet::LoadEntry(g.migrationRoot, migration)) grp.statefulRemaining = std::max(0, dipwallet::StatefulRemaining(migration));
    grp.hasMaxFee = true;
    grp.maxFee = GroupMaxFee(g);
    for (const auto& x : g.exclusions) st.input.exclusions.push_back({x.first, x.second});
    bool changed = false;
    for (BatchRecord& b : g.batches) {
        const dipwallet::PSTBPlanInfo* plan = CachedPlan(b.plan);
        if (!plan) {
            lkms::Batch missing;
            missing.planId = PlanText(b.plan);
            missing.templateValid = false;
            grp.batches.push_back(missing);
            continue;
        }
        lkms::Batch mb = ModelBatch(*plan, &b);
        // Reorg: a sweep or funding that was confirmed is not any more.
        if (mb.sweep == lkms::Sweep::CONFIRMED && !b.sweepSeenConfirmed) {
            b.sweepSeenConfirmed = changed = true;
        } else if (b.sweepSeenConfirmed && mb.sweep != lkms::Sweep::CONFIRMED) {
            grp.reorgPending = true;
        }
        for (const lkms::Funding& f : mb.fundings) {
            const bool seen = std::find(b.fundingsSeenConfirmed.begin(), b.fundingsSeenConfirmed.end(), f.outpoint) !=
                              b.fundingsSeenConfirmed.end();
            if (f.height > 0 && !seen) {
                b.fundingsSeenConfirmed.push_back(f.outpoint);
                changed = true;
            } else if (seen && f.height == 0 && f.state == lkms::FundingState::UNSPENT) {
                grp.reorgPending = true;
            }
        }
        grp.batches.push_back(mb);
    }
    // Cancelled groups: their plans do not count as active.
    st.report = lkms::Evaluate(st.input);
    if (changed && save) SaveGroup(g);
    return st;
}

int BlocksLeft(const lkms::Input& in, const lkms::BatchReport& b, const lkms::Batch& mb)
{
    if (!b.hasChosen) return -1;
    for (const lkms::Funding& f : mb.fundings)
        if (f.outpoint == b.chosen)
            return std::max(0, std::max(in.chain.activationHeight, f.height + in.chain.delay) - (in.chain.tip + 1));
    return -1;
}

UniValue GroupJSON(GroupRecord& g, bool verbose)
{
    GroupState st = EvaluateGroup(g, true);
    UniValue o(UniValue::VOBJ);
    o.pushKV("group_id", g.id);
    o.pushKV("migration_root", HexStr(g.migrationRoot.begin(), g.migrationRoot.end()));
    o.pushKV("migration_address", dipwallet::EncodeAddress(g.migrationRoot));
    o.pushKV("stateful", g.stateful);
    dipwallet::Entry migration;
    if (g.stateful && dipwallet::LoadEntry(g.migrationRoot, migration))
        o.pushKV("stateful_remaining", dipwallet::StatefulRemaining(migration));
    o.pushKV("sized_for_stateful", g.sizedForStateful);
    o.pushKV("coverage_status", st.report.coverage);
    o.pushKV("group_status", st.report.summary.groupStatus);
    o.pushKV("summary", SummaryJSON(st.report.summary));
    UniValue keys(UniValue::VARR);
    for (const lkms::KeyReport& k : st.report.keys) {
        if (!verbose) {
            UniValue x(UniValue::VOBJ);
            x.pushKV("key_id", k.keyId);
            x.pushKV("addresses", Strings(k.addresses));
            x.pushKV("exposure_status", k.exposure);
            keys.push_back(x);
        } else {
            keys.push_back(KeyJSON(k));
        }
    }
    o.pushKV("keys", keys);
    UniValue plans(UniValue::VARR), batches(UniValue::VARR);
    CAmount total = 0, est = 0, actual = 0;
    for (size_t i = 0; i < g.batches.size(); ++i) {
        const BatchRecord& b = g.batches[i];
        plans.push_back(PlanText(b.plan));
        UniValue x(UniValue::VOBJ);
        x.pushKV("batch_id", (int)i);
        x.pushKV("plan_id", PlanText(b.plan));
        const dipwallet::PSTBPlanInfo* plan = CachedPlan(b.plan);
        const lkms::BatchReport* br = i < st.report.batches.size() ? &st.report.batches[i] : nullptr;
        const lkms::Batch& mb = st.input.group.batches[i];
        if (plan) {
            x.pushKV("commitment_address", dipwallet::EncodeAddress(plan->root));
            x.pushKV("outpoints", Outpoints(plan->inputs));
            x.pushKV("legacy_total", ValueFromAmount(plan->inputTotal));
            x.pushKV("output_value", ValueFromAmount(plan->outputValue));
            total += plan->inputTotal;
        }
        x.pushKV("est_fee", ValueFromAmount(b.estFee));
        est += b.estFee;
        UniValue fs(UniValue::VARR);
        for (const lkms::Funding& f : mb.fundings) {
            UniValue y(UniValue::VOBJ);
            y.pushKV("txid", f.outpoint.hash.GetHex());
            y.pushKV("vout", (int)f.outpoint.n);
            y.pushKV("amount", ValueFromAmount(f.amount));
            y.pushKV("height", f.height);
            if (f.height > 0) {
                y.pushKV("maturity_height", std::max(st.input.chain.activationHeight, f.height + st.input.chain.delay));
                y.pushKV("refund_height", f.height + st.input.chain.refundDelay);
            }
            y.pushKV("status", lkms::FundingStateName(f.state));
            y.pushKV("chosen", br && br->hasChosen && br->chosen == f.outpoint);
            fs.push_back(y);
        }
        x.pushKV("fundings", fs);
        if (br && br->hasFee) x.pushKV("fee", ValueFromAmount(br->fee));
        x.pushKV("blocks_left", br ? BlocksLeft(st.input, *br, mb) : -1);
        std::string status = "awaiting_funding";
        if (br) {
            if (br->sweep == lkms::Sweep::CONFIRMED) status = "released";
            else if (br->sweep == lkms::Sweep::MEMPOOL) status = "sweep_pending";
            else if (br->conflict) status = "conflicted";
            else if (br->ready) status = "ready";
            else if (br->funded && !br->mature) status = "awaiting_maturity";
            else if (br->funded && br->coinbaseImmature) status = "awaiting_coinbase_maturity";
            else if (br->funded) status = "blocked";
        }
        x.pushKV("status", status);
        if (!b.signedHex.empty()) {
            CMutableTransaction tx;
            if (DecodeHexTx(tx, b.signedHex)) {
                x.pushKV("sweep_txid", tx.GetHash().GetHex());
                if (plan && br && br->released) {
                    CAmount in = 0;
                    for (const dipwallet::PSTBFunding& f : dipwallet::ListPSTBFundings(*plan))
                        if (f.outpoint == b.signedFunding) in = f.amount;
                    actual += in + plan->inputTotal - plan->outputValue;
                }
            }
            x.pushKV("broadcast", b.broadcast);
        }
        batches.push_back(x);
    }
    o.pushKV("plans", plans);
    o.pushKV("batches", batches);
    o.pushKV("total_amount", ValueFromAmount(total));
    o.pushKV("est_fee_total", ValueFromAmount(est));
    o.pushKV("actual_fee_total", ValueFromAmount(actual));
    UniValue ex(UniValue::VARR);
    for (const auto& x : g.exclusions) {
        UniValue y(UniValue::VOBJ);
        y.pushKV("outpoint", lkms::OutpointText(x.first));
        y.pushKV("reason", x.second);
        ex.push_back(y);
    }
    o.pushKV("exclusions", ex);
    o.pushKV("max_fee", ValueFromAmount(GroupMaxFee(g)));
    o.pushKV("cancelled", g.cancelled);
    if (st.report.coverage == "incomplete") o.pushKV("warning", INCOMPLETE_WARNING);
    return o;
}

GroupRecord& FindGroup(const std::string& id)
{
    auto it = groups.find(id);
    if (it == groups.end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown PSTB group");
    return it->second;
}

std::vector<KeyInfo> KeysFromSeeds(const UniValue& seeds)
{
    std::vector<KeyInfo> keys;
    std::set<std::string> seen;
    auto add = [&](const std::string& s) {
        KeyInfo k;
        KeyFromSeed(s, k, nullptr);
        if (seen.insert(k.ref).second) keys.push_back(k);
    };
    if (seeds.isStr()) {
        add(seeds.get_str());
    } else {
        for (size_t i = 0; i < seeds.get_array().size(); ++i) add(seeds[i].get_str());
    }
    if (keys.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "No legacy keys given");
    return keys;
}

UniValue FeeRateOption(const UniValue& o, CAmount& feeRate)
{
    feeRate = std::max(CWallet::GetRequiredFee(1000), payTxFee.GetFeePerK());
    const UniValue& v = find_value(o, "fee_rate");
    if (!v.isNull()) feeRate = AmountFromValue(v);
    if (feeRate <= 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rate must be positive");
    return NullUniValue;
}

// A user may ask for smaller sweeps than the standard weight limit.
void MaxWeightOption(const UniValue& o, lkms::BatchParams& p)
{
    const UniValue& v = find_value(o, "max_weight");
    if (v.isNull()) return;
    const int64_t w = v.get_int64();
    if (w < lkms::SweepWeight(1, p.inputBytesUncompressed, p) || w > p.maxWeight)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("max_weight must fit one legacy input and be at most %d", p.maxWeight));
    p.maxWeight = w;
}

UniValue PartitionJSON(const std::vector<lkms::Coin>& coins, const std::vector<lkms::PlannedBatch>& parts)
{
    UniValue a(UniValue::VARR);
    for (size_t i = 0; i < parts.size(); ++i) {
        UniValue o(UniValue::VOBJ);
        std::vector<COutPoint> ops;
        for (size_t k : parts[i].coins) ops.push_back(coins[k].outpoint);
        o.pushKV("batch_id", (int)i);
        o.pushKV("outpoints", Outpoints(ops));
        o.pushKV("legacy_total", ValueFromAmount(parts[i].legacyTotal));
        o.pushKV("weight", parts[i].weight);
        o.pushKV("vsize", parts[i].vsize);
        o.pushKV("verification_cost", parts[i].cost);
        o.pushKV("est_fee", ValueFromAmount(parts[i].estFee));
        a.push_back(o);
    }
    return a;
}

void CheckOptions(const UniValue& o, const std::set<std::string>& allowed)
{
    for (const std::string& k : o.getKeys())
        if (!allowed.count(k)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown option: " + k);
}

// --- RPCs ------------------------------------------------------------------------

UniValue getlegacymigrationinfo(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 0)
        throw std::runtime_error(
            "getlegacymigrationinfo\n"
            "\nA summary of the wallet's legacy (P2PKH) keys and their PSTB migration (wallet policy only).\n"
            "Each key covers two P2PKH addresses (compressed and uncompressed public key). Coverage is\n"
            "complete only when every known coin of every key is in an active plan.\n"
            "\nResult: {summary: {legacy_key_count, total_utxos, covered_utxos, uncovered_utxos, coverage_percent,\n"
            "  total_batches, funded_batches, mature_batches, ready_batches, exposure_status, coverage_status,\n"
            "  release_ready, group_status, blocking_reasons}, keys: [{key_id, addresses, total_utxos, total_amount,\n"
            "  covered_utxos, uncovered_utxos, coverage_status, exposure_status}], groups, synced, scan_complete,\n"
            "  pruned_history, note}\n"
            "exposure_status no_known_exposure means: no known exposure in the history this wallet has.\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    Rebuild();
    std::vector<KeyInfo> keys;
    std::set<std::string> seen;
    for (const auto& item : cache.byHash) {
        bool mine = false;
        for (const COutPoint& p : item.second) {
            const CCoins* coins = pcoinsTip->AccessCoins(p.hash);
            const CWalletTx& wtx = pwalletMain->mapWallet.at(p.hash);
            if (pwalletMain->IsMine(wtx.tx->vout[p.n]) == ISMINE_NO) continue;
            if ((coins && coins->IsAvailable(p.n)) || wtx.InMempool()) mine = true;
        }
        if (!mine) continue;
        KeyInfo k;
        KeyFor(item.first, k);
        if (seen.insert(k.ref).second) keys.push_back(k);
    }
    const lkms::Input in = BuildInput(keys);
    const lkms::Report rep = lkms::Evaluate(in);
    UniValue out(UniValue::VOBJ);
    lkms::Summary s = rep.summary;
    for (auto& g : groups) {
        if (g.second.cancelled) continue;
        GroupState st = EvaluateGroup(g.second, true);
        s.totalBatches += st.report.summary.totalBatches;
        s.fundedBatches += st.report.summary.fundedBatches;
        s.matureBatches += st.report.summary.matureBatches;
        s.readyBatches += st.report.summary.readyBatches;
    }
    out.pushKV("summary", SummaryJSON(s));
    UniValue ks(UniValue::VARR);
    for (const lkms::KeyReport& k : rep.keys) {
        UniValue x(UniValue::VOBJ);
        x.pushKV("key_id", k.keyId);
        x.pushKV("addresses", Strings(k.addresses));
        x.pushKV("total_utxos", k.totalUtxos);
        x.pushKV("total_amount", ValueFromAmount(k.totalAmount));
        x.pushKV("covered_utxos", k.coveredUtxos);
        x.pushKV("uncovered_utxos", (int)k.uncovered.size());
        x.pushKV("coverage_status", k.coverage);
        x.pushKV("exposure_status", k.exposure);
        ks.push_back(x);
    }
    out.pushKV("keys", ks);
    UniValue gs(UniValue::VARR);
    for (const auto& g : groups) gs.push_back(g.first);
    out.pushKV("groups", gs);
    out.pushKV("synced", in.facts.synced);
    out.pushKV("scan_complete", in.facts.scanComplete);
    out.pushKV("pruned_history", in.facts.prunedHistory);
    out.pushKV("note", "Wallet policy only. It cannot stop another wallet that holds the same keys.");
    return out;
}

UniValue inspectpstbcoverage(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "inspectpstbcoverage seeds ( {\"fee_rate\":n,\"plans\":[\"plan\",...]} )\n"
            "\nShow every known coin of the legacy keys behind `seeds` and which PSTB plans cover them.\n"
            "Both address forms of each key are included. Nothing is signed or stored.\n"
            "\nArguments:\n"
            "1. seeds    (array or string, required) \"txid:vout\" of P2PKH coins, P2PKH addresses or key_ids\n"
            "            (hex of the compressed public key)\n"
            "2. options  (object, optional) fee_rate (DOGE per kB, for the batch estimate); max_weight (smaller sweeps);\n"
            "            plans: the target plans (covered_by_other_plans counts coins outside them)\n"
            "\nResult: {summary, coverage_status, exposure_status, keys: [{key_id, addresses, coverage_status,\n"
            "  exposure_status, first_exposed_txid, total_utxos, total_amount, covered_utxos, covered_amount,\n"
            "  covered_by_other_plans, uncovered: [{outpoint, amount, reason}], immature_coinbase, pending,\n"
            "  conflicted, locked_by_user, watch_only, scan_complete, unknown_reasons}], eligible, batches\n"
            "  (a proposal for the eligible coins), est_fee_total, warning}\n"
            "reason: excluded, unconfirmed, locked_by_user, watch_only (no signer) or not_in_plan.\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue opts(UniValue::VOBJ);
    if (request.params.size() > 1 && !request.params[1].isNull()) opts = request.params[1].get_obj();
    CheckOptions(opts, {"fee_rate", "plans", "max_weight"});
    CAmount feeRate;
    FeeRateOption(opts, feeRate);
    const std::vector<KeyInfo> keys = KeysFromSeeds(request.params[0]);
    lkms::Input in = BuildInput(keys);
    const UniValue& plans = find_value(opts, "plans");
    if (plans.isArray()) {
        in.hasTargets = true;
        for (size_t i = 0; i < plans.size(); ++i) in.targets.push_back(plans[i].get_str());
    }
    const lkms::Report rep = lkms::Evaluate(in);
    UniValue out(UniValue::VOBJ);
    out.pushKV("summary", SummaryJSON(rep.summary));
    out.pushKV("coverage_status", rep.coverage);
    out.pushKV("exposure_status", rep.exposure);
    UniValue ks(UniValue::VARR);
    for (const lkms::KeyReport& k : rep.keys) ks.push_back(KeyJSON(k));
    out.pushKV("keys", ks);
    std::vector<COutPoint> eligible;
    for (const lkms::Coin& c : rep.eligible) eligible.push_back(c.outpoint);
    out.pushKV("eligible", Outpoints(eligible));
    lkms::BatchParams p = DeriveBatchParams(false, 0, feeRate);
    MaxWeightOption(opts, p);
    std::vector<lkms::PlannedBatch> parts;
    std::string error;
    if (!lkms::PlanBatches(rep.eligible, p, parts, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    out.pushKV("batches", PartitionJSON(rep.eligible, parts));
    CAmount est = 0;
    for (const lkms::PlannedBatch& b : parts) est += b.estFee;
    out.pushKV("est_fee_total", ValueFromAmount(est));
    if (rep.coverage == "incomplete") out.pushKV("warning", INCOMPLETE_WARNING);
    return out;
}

UniValue preparepstbgroup(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "preparepstbgroup seeds ( options )\n"
            "\nMake a PSTB migration group: every eligible coin of the legacy keys behind `seeds` (both address\n"
            "forms) is split into batches that fit the sweep limits. Each batch is a PSTB plan with its own\n"
            "commitment; all batches use one migration key. The wallet locks the coins for the migration.\n"
            "Coins locked with lockunspent, watch-only coins and unconfirmed coins are not added; they stay\n"
            "uncovered, and the group is refused unless allow_incomplete is set.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. seeds    (array or string, required) \"txid:vout\" of P2PKH coins, P2PKH addresses or key_ids\n"
            "2. options  (object, optional)\n"
            "   \"stateful\": bool, a stateful migration key (default false)\n"
            "   \"migration_address\": use this wallet's policy B key again\n"
            "   \"fee_rate\": DOGE per kB for the commitment estimate (default: the wallet fee)\n"
            "   \"commitment\": the value of every commitment (default: the estimate per batch)\n"
            "   \"max_fee\": the highest sweep fee per batch (default: -maxtxfee)\n"
            "   \"exclude\": [{\"outpoint\":\"txid:vout\",\"reason\":\"text\"}] coins to leave out, with a reason.\n"
            "               Coverage then stays incomplete and shows the reason.\n"
            "   \"group\": the id of an existing group: add a batch for its new coins\n"
            "   \"max_weight\": smaller sweeps than the standard weight limit (more batches)\n"
            "   \"allow_incomplete\": bool, make the group although coins stay uncovered (reported)\n"
            "\nResult: the group (see getpstbgroup), existing (true if nothing new was needed)\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    UniValue opts(UniValue::VOBJ);
    if (request.params.size() > 1 && !request.params[1].isNull()) opts = request.params[1].get_obj();
    CheckOptions(opts, {"stateful", "migration_address", "fee_rate", "commitment", "max_fee", "exclude", "group",
                        "allow_incomplete", "max_weight"});
    CAmount feeRate;
    FeeRateOption(opts, feeRate);
    const bool allowIncomplete = find_value(opts, "allow_incomplete").isTrue();
    GroupRecord g;
    const bool extend = !find_value(opts, "group").isNull();
    if (extend) {
        g = FindGroup(find_value(opts, "group").get_str());
        if (g.cancelled) throw JSONRPCError(RPC_INVALID_PARAMETER, "This group was cancelled");
    }
    std::vector<KeyInfo> keys = KeysFromSeeds(request.params[0]);
    if (extend) {
        std::set<std::string> seen;
        for (const KeyInfo& k : keys) seen.insert(k.ref);
        for (const KeyInfo& k : GroupKeys(g))
            if (seen.insert(k.ref).second) keys.push_back(k);
    }
    const UniValue& ex = find_value(opts, "exclude");
    for (size_t i = 0; ex.isArray() && i < ex.size(); ++i) {
        const std::string op = find_value(ex[i], "outpoint").get_str();
        const std::string reason = find_value(ex[i], "reason").isStr() ? find_value(ex[i], "reason").get_str() : "";
        if (reason.empty()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Each excluded coin needs a reason");
        const size_t colon = op.find(':');
        if (colon == std::string::npos) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected \"txid:vout\"");
        g.exclusions.push_back({COutPoint(uint256S(op.substr(0, colon)), atoi(op.substr(colon + 1))), reason});
    }
    lkms::Input in = BuildInput(keys);
    for (const auto& x : g.exclusions) in.exclusions.push_back({x.first, x.second});
    for (const KeyInfo& k : keys)
        if (!k.pubkeyKnown)
            throw JSONRPCError(RPC_WALLET_ERROR, "The wallet does not know the public key of " + k.addresses[0] +
                                                     ", so it cannot find the coins of the other address form.");
    const std::vector<lkms::Coin> eligible = lkms::Eligible(in);
    if (eligible.empty()) {
        // Nothing new: show the group that already covers these keys.
        for (auto& other : groups) {
            if (other.second.cancelled) continue;
            std::set<std::string> gk(other.second.keys.begin(), other.second.keys.end());
            bool all = true;
            for (const KeyInfo& k : keys) all = all && gk.count(k.ref);
            if (all || (extend && other.first == g.id)) {
                UniValue out = GroupJSON(other.second, true);
                out.pushKV("existing", true);
                return out;
            }
        }
        throw JSONRPCError(RPC_WALLET_ERROR, "No eligible coins: the coins of these keys are already in plans, locked, "
                                             "watch-only or unconfirmed.");
    }
    // The migration key: a new one, the given one, or the group's.
    dipwallet::PSTBPrepareOptions popt;
    popt.allowIncomplete = true; // the group checks coverage itself
    if (extend) {
        popt.reuse = true;
        popt.migrationRoot = g.migrationRoot;
    } else if (!find_value(opts, "migration_address").isNull()) {
        CScript script;
        if (!dipwallet::DecodeAddress(find_value(opts, "migration_address").get_str(), script))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid migration address: not a P2MR address of this network");
        popt.reuse = true;
        std::copy(script.begin() + 2, script.end(), popt.migrationRoot.begin());
    }
    if (!find_value(opts, "stateful").isNull()) popt.stateful = find_value(opts, "stateful").get_bool() ? 1 : 0;
    bool stateful = popt.stateful == 1;
    int remaining = stateful ? (int)dipsign::SHRINCS_STATEFUL_CAPACITY : 0;
    if (popt.reuse) {
        dipwallet::Entry e;
        if (!dipwallet::LoadEntry(popt.migrationRoot, e)) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "The migration address is not a key of this wallet");
        stateful = e.UsesStateful();
        remaining = std::max(0, dipwallet::StatefulRemaining(e));
    }
    // Size the batches: stateful signatures only if the key has enough
    // positions for every batch and its refund; else the stateless size.
    std::vector<lkms::PlannedBatch> parts;
    std::string error;
    bool sizedForStateful = false;
    if (stateful) {
        lkms::BatchParams sp = DeriveBatchParams(true, dipsign::SHRINCS_STATEFUL_CAPACITY - 1, feeRate);
        try {
            MaxWeightOption(opts, sp);
            std::vector<lkms::PlannedBatch> sparts;
            if (lkms::PlanBatches(eligible, sp, sparts, error) && (int)(2 * sparts.size()) <= remaining) {
                parts = sparts;
                sizedForStateful = true;
            }
        } catch (const UniValue&) {
        }
    }
    if (!sizedForStateful) {
        lkms::BatchParams p = DeriveBatchParams(false, 0, feeRate);
        MaxWeightOption(opts, p);
        if (!lkms::PlanBatches(eligible, p, parts, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    }
    // Check coverage as if the batches existed, before any key signs.
    lkms::Input check = in;
    for (size_t i = 0; i < parts.size(); ++i) {
        std::vector<COutPoint> ops;
        for (size_t k : parts[i].coins) ops.push_back(eligible[k].outpoint);
        check.plans.push_back({"new" + std::to_string(i), ops, true});
    }
    const lkms::Report rep = lkms::Evaluate(check);
    if (!allowIncomplete && rep.coverage != "complete")
        throw JSONRPCError(RPC_WALLET_ERROR, rep.coverage == "unknown"
            ? "The wallet cannot verify that the group covers every coin of its keys (" + UnknownText(rep) + "). Use {\"allow_incomplete\":true}."
            : std::string(INCOMPLETE_WARNING) + " Not covered:" + UncoveredText(rep) + ". Use {\"allow_incomplete\":true} to make the group anyway.");
    CAmount commitment = 0;
    if (!find_value(opts, "commitment").isNull()) commitment = AmountFromValue(find_value(opts, "commitment"));
    if (!find_value(opts, "max_fee").isNull()) g.maxFee = AmountFromValue(find_value(opts, "max_fee"));
    if (!extend) {
        g.stateful = stateful;
        g.sizedForStateful = sizedForStateful;
        g.createdHeight = chainActive.Height();
        g.feeRate = feeRate;
    } else if (g.sizedForStateful && !sizedForStateful) {
        g.sizedForStateful = false;
    }
    std::vector<COutPoint> all;
    for (const lkms::Coin& c : eligible) all.push_back(c.outpoint);
    for (size_t i = 0; i < parts.size(); ++i) {
        std::vector<COutPoint> ops;
        for (size_t k : parts[i].coins) ops.push_back(eligible[k].outpoint);
        const CAmount amount = commitment > 0 ? std::max(commitment, (CAmount)1) : parts[i].estFee;
        if (g.maxFee > 0 && amount > g.maxFee)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The commitment is higher than max_fee");
        const dipwallet::PSTBPlanInfo info = dipwallet::PreparePSTB(ops, amount, popt);
        if (!popt.reuse) {
            popt.reuse = true;
            popt.migrationRoot = info.migrationRoot;
            popt.stateful = -1;
        }
        BatchRecord b;
        b.plan = info.id;
        b.estFee = parts[i].estFee;
        g.batches.push_back(b);
    }
    if (!extend) {
        g.migrationRoot = popt.migrationRoot;
        g.id = lkms::GroupId(all, g.migrationRoot);
    }
    std::set<std::string> gk(g.keys.begin(), g.keys.end());
    for (const KeyInfo& k : keys)
        if (gk.insert(k.ref).second) g.keys.push_back(k.ref);
    SaveGroup(g);
    for (const BatchRecord& b : g.batches) {
        PlanMeta m = planMeta.count(b.plan) ? planMeta[b.plan] : PlanMeta();
        if (m.group != g.id) {
            m.group = g.id;
            SavePlanMeta(b.plan, m);
        }
    }
    UniValue out = GroupJSON(groups[g.id], true);
    out.pushKV("existing", false);
    out.pushKV("allow_incomplete", allowIncomplete);
    return out;
}

UniValue listpstbgroups(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listpstbgroups\n"
            "\nList the wallet's PSTB migration groups.\n"
            "\nResult: [{group_id, group_status, coverage_status, release_ready, migration_address, plans, summary}]\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue out(UniValue::VARR);
    for (auto& g : groups) {
        GroupState st = EvaluateGroup(g.second, true);
        UniValue o(UniValue::VOBJ);
        o.pushKV("group_id", g.first);
        o.pushKV("group_status", st.report.summary.groupStatus);
        o.pushKV("coverage_status", st.report.coverage);
        o.pushKV("release_ready", st.report.summary.releaseReady);
        o.pushKV("migration_address", dipwallet::EncodeAddress(g.second.migrationRoot));
        UniValue plans(UniValue::VARR);
        for (const BatchRecord& b : g.second.batches) plans.push_back(PlanText(b.plan));
        o.pushKV("plans", plans);
        o.pushKV("summary", SummaryJSON(st.report.summary));
        out.push_back(o);
    }
    return out;
}

UniValue getpstbgroup(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "getpstbgroup \"group_id\"\n"
            "\nShow a PSTB migration group: keys, coverage, exposure, batches, fundings and readiness.\n"
            "\nResult: {group_id, migration_root, migration_address, stateful, stateful_remaining, coverage_status,\n"
            "  group_status, summary, keys, plans, batches: [{batch_id, plan_id, commitment_address, outpoints,\n"
            "  legacy_total, output_value, est_fee, fundings: [{txid, vout, amount, height, maturity_height,\n"
            "  refund_height, status, chosen}], fee, blocks_left, status, sweep_txid, broadcast}], total_amount,\n"
            "  est_fee_total, actual_fee_total, exclusions, max_fee, cancelled, warning}\n"
            "group_status: awaiting_funding, awaiting_maturity, awaiting_coinbase_maturity, ready,\n"
            "partially_released, completed, conflicted, reorg_pending or cancelled. Automatic release needs\n"
            "summary.release_ready; blocking_reasons says what is missing.\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    return GroupJSON(FindGroup(request.params[0].get_str()), true);
}

UniValue releasepstbgroup(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() < 1 || request.params.size() > 2)
        throw std::runtime_error(
            "releasepstbgroup \"group_id\" ( {\"dry_run\":bool,\"max_fee\":n,\"allow_high_fee\":bool} )\n"
            "\nRelease every ready batch of a group together. Refused unless the whole group is ready\n"
            "(summary.release_ready): complete coverage, every batch funded and mature, fees within limits.\n"
            "First every check that can run before signing; then each batch is signed once and the signed\n"
            "sweep is stored in wallet.dat before anything is sent; each sweep is tested against this node's\n"
            "rules; then all are sent. A stored sweep is sent again as is (no new signature). Batches that\n"
            "are already sent or confirmed are skipped, so a partial release can be continued.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. group_id  (string, required)\n"
            "2. options   (object, optional) dry_run: sign, store and test, do not send (tested: [{plan_id, txid,\n"
            "             hex, fee, stored}]); max_fee: the highest fee per\n"
            "             batch (also stored); allow_high_fee: allow a fee above -maxtxfee\n"
            "\nResult: {group_id, released: [{plan_id, txid, fee, status}], skipped, failed, summary}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    UniValue opts(UniValue::VOBJ);
    if (request.params.size() > 1 && !request.params[1].isNull()) opts = request.params[1].get_obj();
    CheckOptions(opts, {"dry_run", "max_fee", "allow_high_fee"});
    GroupRecord& g = FindGroup(request.params[0].get_str());
    const bool dryRun = find_value(opts, "dry_run").isTrue();
    const bool allowHighFee = find_value(opts, "allow_high_fee").isTrue();
    if (!find_value(opts, "max_fee").isNull()) {
        g.maxFee = AmountFromValue(find_value(opts, "max_fee"));
        SaveGroup(g);
    }
    GroupState st = EvaluateGroup(g, true);
    std::vector<std::string> why = st.report.summary.blockingReasons;
    if (allowHighFee && std::find(why.begin(), why.end(), "fee_limit") != why.end()) {
        // allow_high_fee lifts -maxtxfee only; the group's own max_fee stays.
        bool overUser = false;
        for (const lkms::BatchReport& b : st.report.batches)
            overUser = overUser || (!b.released && b.hasFee && g.maxFee > 0 && b.fee > g.maxFee);
        if (!overUser) why.erase(std::remove(why.begin(), why.end(), "fee_limit"), why.end());
    }
    if (!why.empty()) {
        std::string list;
        for (const std::string& w : why) list += (list.empty() ? "" : ", ") + w;
        std::string msg = "The group is not ready for release: " + list + ".";
        if (st.report.coverage == "incomplete") msg += std::string(" ") + INCOMPLETE_WARNING;
        throw JSONRPCError(RPC_WALLET_ERROR, msg);
    }
    // Preflight: the checks that need no signature, for every batch first.
    struct Work { size_t index; const dipwallet::PSTBPlanInfo* plan; COutPoint funding; CMutableTransaction tx; bool stored = false; CAmount fee = 0; };
    std::vector<Work> work;
    UniValue skipped(UniValue::VARR), failed(UniValue::VARR), released(UniValue::VARR);
    int needSignatures = 0;
    for (size_t i = 0; i < g.batches.size(); ++i) {
        const lkms::BatchReport& br = st.report.batches[i];
        if (br.released) {
            skipped.push_back(PlanText(g.batches[i].plan));
            continue;
        }
        Work w;
        w.index = i;
        w.plan = CachedPlan(g.batches[i].plan);
        if (!w.plan || !br.hasChosen) throw JSONRPCError(RPC_WALLET_ERROR, "A batch has no usable commitment");
        w.funding = br.chosen;
        w.fee = br.fee;
        const BatchRecord& rec = g.batches[i];
        if (!rec.signedHex.empty() && rec.signedFunding == w.funding && DecodeHexTx(w.tx, rec.signedHex)) w.stored = true;
        else ++needSignatures;
        work.push_back(w);
    }
    // SHRINCS capacity for every signature this release needs.
    dipwallet::Entry migration;
    if (g.stateful && dipwallet::LoadEntry(g.migrationRoot, migration) && g.sizedForStateful &&
        dipwallet::StatefulRemaining(migration) < needSignatures)
        throw JSONRPCError(RPC_WALLET_ERROR, strprintf("The migration key has %d stateful signatures left, %d are needed. "
                                                       "The batches were sized for stateful signatures.",
                                                       dipwallet::StatefulRemaining(migration), needSignatures));
    // Sign what is missing and store each signed sweep before anything is sent.
    for (Work& w : work) {
        if (w.stored) continue;
        CAmount fee = 0;
        bool ready = false;
        w.tx = dipwallet::ReleasePSTB(w.plan->id, w.funding, fee, ready, false, true, allowHighFee, nullptr);
        BatchRecord& rec = g.batches[w.index];
        rec.signedHex = EncodeHexTx(CTransaction(w.tx));
        rec.signedFunding = w.funding;
        rec.broadcast.clear();
        SaveGroup(g);
    }
    // Test every sweep with this node's rules before the first key is shown.
    for (Work& w : work) {
        const CTransaction tx(w.tx);
        std::string reason;
        CCoinsViewCache view(pcoinsTip);
        int64_t budget = 0;
        const int next = chainActive.Height() + 1;
        bool ok = view.HaveInputs(tx) && dip::Check(tx, view, next, budget, true, false);
        if (ok) {
            LOCK(mempool.cs);
            ok = CheckFinalTx(tx) && CheckSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS);
        }
        if (ok && !IsStandardTx(tx, reason, true)) ok = false;
        const int64_t vsize = GetVirtualTransactionSize(tx);
        if (ok && w.fee < ::minRelayTxFeeRate.GetFee(vsize)) {
            ok = false;
            reason = "fee below the relay minimum (a child can pay for it: CPFP)";
        }
        if (!ok) {
            UniValue f(UniValue::VOBJ);
            f.pushKV("plan_id", PlanText(w.plan->id));
            f.pushKV("error", reason.empty() ? "not valid for the next block" : reason);
            failed.push_back(f);
            w.plan = nullptr;
        }
    }
    if (dryRun) {
        UniValue out(UniValue::VOBJ);
        out.pushKV("group_id", g.id);
        UniValue tested(UniValue::VARR);
        for (const Work& w : work) {
            if (!w.plan) continue;
            UniValue t(UniValue::VOBJ);
            t.pushKV("plan_id", PlanText(w.plan->id));
            t.pushKV("txid", w.tx.GetHash().GetHex());
            t.pushKV("hex", EncodeHexTx(CTransaction(w.tx)));
            t.pushKV("fee", ValueFromAmount(w.fee));
            t.pushKV("stored", w.stored);
            tested.push_back(t);
        }
        out.pushKV("tested", tested);
        out.pushKV("failed", failed);
        out.pushKV("dry_run", true);
        return out;
    }
    // Send every independent sweep. The keys are shown from now on.
    for (Work& w : work) {
        if (!w.plan) continue;
        const CTransaction tx(w.tx);
        NoteExposure(tx, "pstb_sweep");
        std::string error;
        BatchRecord& rec = g.batches[w.index];
        UniValue r(UniValue::VOBJ);
        r.pushKV("plan_id", PlanText(w.plan->id));
        r.pushKV("txid", tx.GetHash().GetHex());
        r.pushKV("fee", ValueFromAmount(w.fee));
        if (mempool.exists(tx.GetHash()) || dipwallet::CommitSend(w.tx, error)) {
            rec.broadcast = "sent";
            r.pushKV("status", "sent");
            released.push_back(r);
        } else {
            rec.broadcast = "rejected: " + error;
            r.pushKV("status", rec.broadcast);
            failed.push_back(r);
        }
        SaveGroup(g);
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("group_id", g.id);
    out.pushKV("released", released);
    out.pushKV("skipped", skipped);
    out.pushKV("failed", failed);
    out.pushKV("summary", SummaryJSON(EvaluateGroup(g, true).report.summary));
    return out;
}

UniValue cancelpstbgroup(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "cancelpstbgroup \"group_id\"\n"
            "\nCancel a PSTB migration group that is not released. Its plans stop being active: the wallet\n"
            "removes their migration locks and unlocks their coins (unless another active plan uses them).\n"
            "Commitments stay; refund each one with pstbrefund after its refund height. A sweep that was\n"
            "already sent cannot be cancelled.\n"
            "\nResult: {group_id, cancelled_plans, unlocked, refunds: [{plan_id, outpoint, refund_height}]}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    GroupRecord& g = FindGroup(request.params[0].get_str());
    GroupState st = EvaluateGroup(g, true);
    for (const lkms::BatchReport& b : st.report.batches)
        if (b.sweep == lkms::Sweep::MEMPOOL)
            throw JSONRPCError(RPC_WALLET_ERROR, "A sweep of this group waits in the mempool; it cannot be cancelled.");
    UniValue plans(UniValue::VARR), unlocked(UniValue::VARR), refunds(UniValue::VARR);
    std::vector<COutPoint> freed;
    for (const BatchRecord& b : g.batches) {
        const dipwallet::PSTBPlanInfo* plan = CachedPlan(b.plan);
        if (plan && dipwallet::GetPSTBState(*plan) == dipwallet::PSTBState::RELEASED) continue;
        PlanMeta m = planMeta.count(b.plan) ? planMeta[b.plan] : PlanMeta();
        m.cancelled = true;
        m.group = g.id;
        SavePlanMeta(b.plan, m);
        plans.push_back(PlanText(b.plan));
        if (!plan) continue;
        freed.insert(freed.end(), plan->inputs.begin(), plan->inputs.end());
        for (const dipwallet::PSTBFunding& f : dipwallet::ListPSTBFundings(*plan)) {
            if (!f.Unspent() || f.height == 0) continue;
            UniValue r(UniValue::VOBJ);
            r.pushKV("plan_id", PlanText(b.plan));
            r.pushKV("outpoint", lkms::OutpointText(f.outpoint));
            r.pushKV("refund_height", f.refundAt);
            refunds.push_back(r);
        }
    }
    g.cancelled = true;
    SaveGroup(g);
    Rebuild();
    for (const COutPoint& o : freed)
        if (!cache.locked.count(o) && pwalletMain->IsLockedCoin(o.hash, o.n)) {
            pwalletMain->UnlockCoin(o);
            unlocked.push_back(lkms::OutpointText(o));
        }
    UniValue out(UniValue::VOBJ);
    out.pushKV("group_id", g.id);
    out.pushKV("cancelled_plans", plans);
    out.pushKV("unlocked", unlocked);
    out.pushKV("refunds", refunds);
    return out;
}

const CRPCCommand commands[] = {
    {"wallet", "getlegacymigrationinfo", &getlegacymigrationinfo, false, {}},
    {"wallet", "inspectpstbcoverage", &inspectpstbcoverage, false, {"seeds", "options"}},
    {"wallet", "preparepstbgroup", &preparepstbgroup, false, {"seeds", "options"}},
    {"wallet", "listpstbgroups", &listpstbgroups, false, {}},
    {"wallet", "getpstbgroup", &getpstbgroup, false, {"group_id"}},
    {"wallet", "releasepstbgroup", &releasepstbgroup, false, {"group_id", "options"}},
    {"wallet", "cancelpstbgroup", &cancelpstbgroup, false, {"group_id"}},
};
} // namespace

// --- for the GUI ---------------------------------------------------------------

CoverageView InspectCoins(const std::vector<COutPoint>& seeds, const std::vector<uint256>& targetPlans)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    CoverageView v;
    std::vector<COutPoint> ops = seeds;
    Rebuild();
    for (const uint256& id : targetPlans)
        if (const dipwallet::PSTBPlanInfo* p = CachedPlan(id)) ops.insert(ops.end(), p->inputs.begin(), p->inputs.end());
    const std::vector<KeyInfo> keys = KeysOfOutpoints(ops);
    lkms::Input in = BuildInput(keys);
    if (!targetPlans.empty()) {
        in.hasTargets = true;
        for (const uint256& id : targetPlans) in.targets.push_back(PlanText(id));
    }
    v.report = lkms::Evaluate(in);
    for (const KeyInfo& k : keys) v.addresses.insert(v.addresses.end(), k.addresses.begin(), k.addresses.end());
    for (const lkms::KeyReport& k : v.report.keys) {
        v.totalAmount += k.totalAmount;
        v.coveredAmount += k.coveredAmount;
    }
    v.batchCoins = v.report.eligible;
    std::string error;
    lkms::PlanBatches(v.batchCoins, DeriveBatchParams(false, 0, std::max(CWallet::GetRequiredFee(1000), payTxFee.GetFeePerK())),
                      v.batches, error);
    for (const lkms::PlannedBatch& b : v.batches) v.estFee += b.estFee;
    return v;
}

std::vector<GroupView> ListGroups()
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    std::vector<GroupView> out;
    for (auto& g : groups) {
        GroupState st = EvaluateGroup(g.second, true);
        GroupView v;
        v.id = g.first;
        v.report = st.report;
        v.cancelled = g.second.cancelled;
        for (const KeyInfo& k : st.keys) v.addresses.insert(v.addresses.end(), k.addresses.begin(), k.addresses.end());
        for (size_t i = 0; i < g.second.batches.size(); ++i) {
            v.plans.push_back(g.second.batches[i].plan);
            v.estFee += g.second.batches[i].estFee;
            v.blocksLeft.push_back(i < st.report.batches.size() ? BlocksLeft(st.input, st.report.batches[i], st.input.group.batches[i]) : -1);
        }
        for (const lkms::KeyReport& k : st.report.keys) v.totalAmount += k.totalAmount;
        out.push_back(v);
    }
    return out;
}

std::string GroupOfPlan(const uint256& planId)
{
    auto it = planMeta.find(planId);
    return it == planMeta.end() ? std::string() : it->second.group;
}

CAmount PlanMaxFee(const uint256& planId, bool allowHighFee)
{
    CAmount m = !allowHighFee && maxTxFee > 0 ? maxTxFee : MAX_MONEY;
    const std::string group = GroupOfPlan(planId);
    auto it = groups.find(group);
    if (!group.empty() && it != groups.end() && it->second.maxFee > 0)
        m = std::min(m, it->second.maxFee);
    return m;
}

void RegisterLKMSRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
    dipwallet::AddLoadHook(OnLoad);
    dipwallet::SetCoinFilter(CoinFilter);
    dipwallet::SetImportHooks(OnImport, OnFullRescan);
}
} // namespace lkmswallet
