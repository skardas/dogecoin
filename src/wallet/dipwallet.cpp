// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#include "wallet/dipwallet.h"

#include "base58.h"
#include "chain.h"
#include "net.h"
#include "policy/policy.h"
#include "txmempool.h"
#include "chainparams.h"
#include "coins.h"
#include "core_io.h"
#include "primitives/transaction.h"
#include "random.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/db.h"
#include "wallet/dipseed.h"
#include "wallet/dipsign.h"
#include "wallet/wallet.h"

#include <boost/filesystem.hpp>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <unistd.h>
#include <set>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include "dip.h"
#include "dipaddress.h"

#include <univalue.h>

bool EnsureWalletIsAvailable(bool avoidException);
void EnsureWalletIsUnlocked();
std::string HelpRequiringPassphrase();

namespace dipwallet {
namespace {
const char RECORD[] = "dipp2mr";

CCriticalSection csRoots;
std::set<uint256> roots;   // keys of this wallet
std::set<uint256> watched; // not keys: PSTB commitments
bool rootsLoaded = false;

std::vector<void (*)(std::vector<uint256>&)>& WatchSources()
{
    static std::vector<void (*)(std::vector<uint256>&)> sources;
    return sources;
}

std::vector<void (*)()>& LoadHooks()
{
    static std::vector<void (*)()> hooks;
    return hooks;
}

std::string (*outputRule)(const CScript& script) = nullptr;
int (*coinFilter)(const COutPoint& p, const CScript& script) = nullptr;
void (*importHook)(const CScript& script, bool rescanned) = nullptr;
void (*rescanHook)() = nullptr;
std::string (*inputRule)(const CScript& script) = nullptr;
bool pstbEnabled = false;

class DipDB : public CDB
{
public:
    // Named from the setting so the records can be read while the wallet loads.
    DipDB() : CDB(GetArg("-wallet", DEFAULT_WALLET_DAT), "r+", true) {}
    bool Put(const Entry& e) { return Write(std::make_pair(std::string(RECORD), e.Root()), e); }
    bool Get(const uint256& root, Entry& e) { return Read(std::make_pair(std::string(RECORD), root), e); }
    bool GetHome(uint256& id) { return Read(std::string("dipstatehome"), id); }
    bool PutHome(const uint256& id) { return Write(std::string("dipstatehome"), id); }
    std::vector<Entry> All()
    {
        std::vector<Entry> out;
        Dbc* cursor = GetCursor();
        if (!cursor) return out;
        while (true) {
            CDataStream key(SER_DISK, CLIENT_VERSION), value(SER_DISK, CLIENT_VERSION);
            if (ReadAtCursor(cursor, key, value) != 0) break;
            std::string type;
            key >> type;
            if (type != RECORD) continue;
            Entry e;
            value >> e;
            out.push_back(e);
        }
        cursor->close();
        return out;
    }
};

const char* SuiteName(unsigned char suite)
{
    return suite == dipsign::SUITE_SHRINCS ? "shrincs" : suite == dipsign::SUITE_P521 ? "p521" : "falcon1024";
}

// Create <datadir>/shrincs-reservations/<sha256(pubkey)>-<position> exclusively.
enum class Reservation { Reserved, Used, Error };

Reservation ReservePosition(const Bytes& pub, uint32_t position)
{
    uint256 id;
    CSHA256().Write(pub.data(), pub.size()).Finalize(id.begin());
    const boost::filesystem::path dir = GetDataDir() / "shrincs-reservations";
    try {
        boost::filesystem::create_directories(dir);
    } catch (const boost::filesystem::filesystem_error&) {
        return Reservation::Error;
    }
    const std::string name = HexStr(id.begin(), id.end()) + "-" + std::to_string(position);
    const auto marker = dir / name;
    FILE* f = fopen(marker.string().c_str(), "wx");
    if (!f) {
        if (errno != EEXIST) return Reservation::Error;
        boost::system::error_code ec;
        const auto status = boost::filesystem::symlink_status(marker, ec);
        return !ec && boost::filesystem::is_regular_file(status) ? Reservation::Used : Reservation::Error;
    }
    const bool ok = fflush(f) == 0 && fsync(fileno(f)) == 0;
    // Keep a possibly written marker even on error. Never reuse that slot.
    return fclose(f) == 0 && ok ? Reservation::Reserved : Reservation::Error;
}

// wallet.dat holds a random id (record "dipstatehome"). The file
// <datadir>/shrincs-wallets/<id> says that this data directory holds the
// position markers of that wallet.dat.

bool WriteMarker(const boost::filesystem::path& marker)
{
    FILE* f = fopen(marker.string().c_str(), "w");
    if (!f) return false;
    const bool ok = fflush(f) == 0 && fsync(fileno(f)) == 0;
    return fclose(f) == 0 && ok;
}

bool Secret(const CPubKey& anchor, CKey& key)
{
    return pwalletMain->GetKey(anchor.GetID(), key) && key.IsValid() && key.size() == 32;
}

const char* Hrp() { return DipHrp(); }
} // namespace

Bytes Entry::Body() const
{
    Bytes body{0, (unsigned char)clauses.size()};
    for (const Clause& c : clauses) {
        const uint256 k = dip::Key(c.suite, c.pub);
        body.push_back(c.suite);
        body.push_back(1);
        body.push_back(1);
        body.insert(body.end(), k.begin(), k.end());
    }
    return body;
}

uint256 Entry::Root() const { return dip::Leaf(0xd2, Body()); }

namespace {
// seedIndex < 0: anchors from the keypool. Otherwise from the P2MR seed.
bool MakeEntry(const std::string& policy, const std::string& purpose, bool stateful, int64_t seedIndex,
               Entry& entry, std::string& error)
{
    std::vector<unsigned char> suites;
    if (policy == "A") suites = {dipsign::SUITE_P521};
    else if (policy == "B") suites = {dipsign::SUITE_SHRINCS};
    else if (policy == "C") suites = {dipsign::SUITE_FALCON};
    else if (policy == "D") suites = {dipsign::SUITE_SHRINCS, dipsign::SUITE_FALCON};
    else {
        error = "Policy must be A, B, C or D";
        return false;
    }
    if (pwalletMain->IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    entry = Entry();
    entry.policy = policy;
    entry.purpose = purpose;
    entry.stateful = stateful;
    if (seedIndex >= 0) {
        entry.seedIndex = (int32_t)seedIndex;
        entry.seedAccount = dipseed::Account();
    }
    // One anchor per clause keeps the keys of policy D independent.
    for (unsigned i = 0; i < suites.size(); ++i) {
        Clause c;
        c.suite = suites[i];
        if (seedIndex < 0) c.anchor = pwalletMain->GenerateNewKey();
        else if (!dipseed::Anchor(policy, purpose, (uint32_t)seedIndex, i, c.anchor, error)) return false;
        CKey key;
        if (!Secret(c.anchor, key) || !dipsign::DerivePublicKey((dipsign::Suite)c.suite, key.begin(), c.pub)) {
            error = "Key derivation failed";
            return false;
        }
        entry.clauses.push_back(c);
    }
    if (!StoreEntry(entry)) {
        error = "Could not write wallet.dat";
        return false;
    }
    return true;
}
} // namespace

bool NewEntry(const std::string& policy, const std::string& purpose, bool stateful, Entry& entry, std::string& error)
{
    if (pwalletMain->IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    if (stateful && policy != "B" && policy != "D") {
        error = "Stateful signing requires policy B or D";
        return false;
    }
    if (!dipseed::HaveSeed()) return MakeEntry(policy, purpose, stateful, -1, entry, error);
    // Seed indexes in use for this policy and purpose: recovered keys,
    // look-ahead keys of a restore and stateful keys.
    int64_t last = -1;
    std::set<int64_t> statefulIndexes;
    const uint32_t account = dipseed::Account();
    for (const Entry& e : ListEntries()) {
        if (e.seedIndex < 0 || e.seedAccount != account || e.policy != policy || e.purpose != purpose) continue;
        last = std::max<int64_t>(last, e.seedIndex);
        if (e.UsesStateful()) statefulIndexes.insert(e.seedIndex);
    }
    // Never make an existing key stateful. In another copy of this wallet a
    // recovered or look-ahead key may have signed statefully already, even in
    // a transaction that never confirmed. A stateful key gets a new index past
    // all of them.
    if (stateful) return MakeEntry(policy, purpose, stateful, last + 1, entry, error);
    uint32_t index;
    do {
        if (!dipseed::Reserve(policy, purpose, index, error)) return false;
    } while (statefulIndexes.count(index));
    return MakeEntry(policy, purpose, stateful, index, entry, error);
}

bool NewSeedEntry(const std::string& policy, const std::string& purpose, bool stateful, uint32_t index,
                  Entry& entry, std::string& error)
{
    if (stateful && policy != "B" && policy != "D") {
        error = "Stateful signing requires policy B or D";
        return false;
    }
    return MakeEntry(policy, purpose, stateful, index, entry, error);
}

bool LoadEntry(const uint256& root, Entry& entry)
{
    DipDB db;
    return db.Get(root, entry);
}

bool StoreEntry(const Entry& entry)
{
    bool ok;
    {
        DipDB db;
        ok = db.Put(entry);
    } // Close() checkpoints the environment
    if (ok) {
        LOCK(csRoots);
        roots.insert(entry.Root());
    }
    return ok && bitdb.dbenv->log_flush(nullptr) == 0;
}

bool IsMineScript(const CScript& script)
{
    if (!dip::IsRoot(script)) return false;
    LOCK(csRoots);
    if (!rootsLoaded) {
        try {
            for (const Entry& e : ListEntries()) roots.insert(e.Root());
            std::vector<uint256> more;
            for (auto source : WatchSources()) source(more);
            watched.insert(more.begin(), more.end());
            rootsLoaded = true;
        } catch (const std::exception& e) {
            LogPrintf("dipwallet: P2MR records unavailable: %s\n", e.what());
            return false;
        }
    }
    uint256 root;
    std::copy(script.begin() + 2, script.end(), root.begin());
    return roots.count(root) > 0 || watched.count(root) > 0;
}

namespace {
// A P2MR output paying one of this wallet's keys (not a watched root).
bool IsKeyScript(const CScript& script)
{
    if (!IsMineScript(script)) return false;
    uint256 root;
    std::copy(script.begin() + 2, script.end(), root.begin());
    LOCK(csRoots);
    return roots.count(root) > 0;
}
} // namespace

void WatchRoot(const uint256& root)
{
    LOCK(csRoots);
    watched.insert(root);
}

void AddWatchSource(void (*source)(std::vector<uint256>& roots)) { WatchSources().push_back(source); }

void AddLoadHook(void (*hook)()) { LoadHooks().push_back(hook); }

void EnablePSTB() { pstbEnabled = true; }

bool PSTBEnabled() { return pstbEnabled; }

void SetOutputRule(std::string (*rule)(const CScript& script)) { outputRule = rule; }

std::string CheckOutput(const CScript& script)
{
    AssertLockHeld(cs_main);
    return outputRule ? outputRule(script) : std::string();
}

void SetInputRule(std::string (*rule)(const CScript& script)) { inputRule = rule; }

void SetCoinFilter(int (*filter)(const COutPoint& p, const CScript& script)) { coinFilter = filter; }

int CoinFilter(const COutPoint& p, const CScript& script)
{
    // No DIP records or locks where no DIP is scheduled.
    if (!P2MRScheduled()) return 0;
    return coinFilter ? coinFilter(p, script) : 0;
}

void SetImportHooks(void (*onImport)(const CScript& script, bool rescanned), void (*onFullRescan)())
{
    importHook = onImport;
    rescanHook = onFullRescan;
}

void NoteImport(const CScript& script, bool rescanned)
{
    if (!P2MRScheduled()) return;
    if (importHook) importHook(script, rescanned);
}

void CollectImportedKeys(const UniValue& data, const UniValue& result, std::vector<CScript>& scripts)
{
    if (!result["success"].get_bool()) return;
    std::vector<CKeyID> ids;
    const UniValue& spk = data["scriptPubKey"];
    CTxDestination dest;
    if (spk.isStr()) {
        const std::vector<unsigned char> raw(ParseHex(spk.get_str()));
        if (ExtractDestination(CScript(raw.begin(), raw.end()), dest) && boost::get<CKeyID>(&dest)) ids.push_back(boost::get<CKeyID>(dest));
    } else if (spk.isObject() && spk.exists("address")) {
        CBitcoinAddress a(spk["address"].get_str());
        CKeyID id;
        if (a.IsValid() && a.GetKeyID(id)) ids.push_back(id);
    }
    if (data.exists("pubkeys"))
        for (const UniValue& pk : data["pubkeys"].getValues()) {
            const std::vector<unsigned char> raw(ParseHex(pk.get_str()));
            CPubKey pub(raw.begin(), raw.end());
            if (pub.IsFullyValid()) ids.push_back(pub.GetID());
        }
    if (data.exists("keys"))
        for (const UniValue& k : data["keys"].getValues()) {
            CBitcoinSecret secret;
            if (secret.SetString(k.get_str()) && secret.GetKey().IsValid()) ids.push_back(secret.GetKey().GetPubKey().GetID());
        }
    for (const CKeyID& id : ids) scripts.push_back(GetScriptForDestination(id));
}

void NoteFullRescan()
{
    if (!P2MRScheduled()) return;
    if (rescanHook) rescanHook();
}

std::string CheckInput(const CScript& script)
{
    AssertLockHeld(cs_main);
    return inputRule ? inputRule(script) : std::string();
}

CAmount LegacySpendable(const CCoinControl* coinControl, std::string& refused)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    refused.clear();
    std::vector<COutput> coins;
    pwalletMain->AvailableCoins(coins, true, coinControl);
    CAmount total = 0;
    for (const COutput& o : coins) {
        if (!o.fSpendable) continue;
        const CTxOut& out = o.tx->tx->vout[o.i];
        const std::string error = CheckInput(out.scriptPubKey);
        if (!error.empty()) refused = error;
        else total += out.nValue;
    }
    return total;
}

std::string CheckLegacyTx(const CTransaction& tx)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    for (const CTxIn& txin : tx.vin) {
        auto it = pwalletMain->mapWallet.find(txin.prevout.hash);
        if (it == pwalletMain->mapWallet.end() || txin.prevout.n >= it->second.tx->vout.size()) continue;
        const std::string error = CheckInput(it->second.tx->vout[txin.prevout.n].scriptPubKey);
        if (!error.empty()) return error;
    }
    for (const CTxOut& out : tx.vout) {
        const std::string error = CheckOutput(out.scriptPubKey);
        if (!error.empty()) return error;
    }
    return std::string();
}

namespace {
// A wallet.dat restored from a backup, or copied from another data directory,
// does not know which stateful positions the old copy used after the copy was
// made. Its stateful keys sign statelessly from now on. Each move gets a new
// id, so restoring the same old backup again is found too.
void CheckStateHome()
{
    LOCK(pwalletMain->cs_wallet);
    const boost::filesystem::path dir = GetDataDir() / "shrincs-wallets";
    uint256 id;
    bool known;
    {
        DipDB db;
        known = db.GetHome(id);
    }
    try {
        boost::filesystem::create_directories(dir);
    } catch (const boost::filesystem::filesystem_error&) {
        LogPrintf("dipwallet: cannot create %s\n", dir.string());
        return;
    }
    if (known && boost::filesystem::exists(dir / id.GetHex())) return;
    if (known) {
        int stopped = 0;
        for (Entry e : ListEntries()) {
            if (!e.UsesStateful() || e.nextCounter >= dipsign::SHRINCS_STATEFUL_CAPACITY) continue;
            e.nextCounter = dipsign::SHRINCS_STATEFUL_CAPACITY;
            if (StoreEntry(e)) ++stopped;
        }
        LogPrintf("dipwallet: wallet.dat was used in another data directory (a backup or a copy). "
                  "%d stateful SHRINCS keys now sign statelessly, so no position is used twice.\n", stopped);
    }
    GetStrongRandBytes(id.begin(), 32);
    // The marker first: if writing the id fails, the next start finds the
    // old id without a marker and stops stateful signing again.
    if (!WriteMarker(dir / id.GetHex())) {
        LogPrintf("dipwallet: cannot write the wallet marker in %s\n", dir.string());
        return;
    }
    DipDB db;
    if (!db.PutHome(id)) LogPrintf("dipwallet: cannot write the wallet id\n");
}
} // namespace

int StatefulRemaining(const Entry& entry)
{
    if (!entry.UsesStateful()) return -1;
    return (int)(dipsign::SHRINCS_STATEFUL_CAPACITY - std::min(entry.nextCounter, dipsign::SHRINCS_STATEFUL_CAPACITY));
}

bool SalvageAggressive(CDBEnv& dbenv, const std::string& filename)
{
    if (!P2MRScheduled()) return true;
    bool intact;
    {
        LOCK(dbenv.cs_db);
        Db db(dbenv.dbenv, 0);
        intact = db.verify(filename.c_str(), NULL, NULL, 0) == 0;
    }
    if (intact) LogPrintf("DIP regtest: %s verifies, normal salvage\n", filename);
    return !intact;
}

void OnWalletLoaded()
{
    // Nothing to load where no DIP is scheduled (main, testnet, plain regtest):
    // no state home record, no shrincs-wallets folder, no rescans.
    if (!pwalletMain || !P2MRScheduled()) return;
    CheckStateHome();
    CScript probe = CScript() << OP_2 << std::vector<unsigned char>(32, 0);
    IsMineScript(probe); // load the root set
    for (auto hook : LoadHooks()) hook();
}

std::vector<Unspent> ListUnspent(int minconf, bool includeLocked)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    std::vector<Unspent> out;
    for (const auto& item : pwalletMain->mapWallet) {
        const CWalletTx& wtx = item.second;
        if (!CheckFinalTx(*wtx.tx)) continue;
        const int depth = wtx.GetDepthInMainChain();
        if (depth < minconf || depth < 0) continue;
        if (wtx.IsCoinBase() && wtx.GetBlocksToMaturity() > 0) continue;
        for (unsigned n = 0; n < wtx.tx->vout.size(); ++n) {
            const CTxOut& txout = wtx.tx->vout[n];
            if (!IsKeyScript(txout.scriptPubKey) || pwalletMain->IsSpent(item.first, n)) continue;
            if (!includeLocked && pwalletMain->IsLockedCoin(item.first, n)) continue;
            out.push_back(Unspent{COutPoint(item.first, n), txout, depth, wtx.IsCoinBase()});
        }
    }
    return out;
}

std::vector<Entry> ListEntries()
{
    DipDB db;
    return db.All();
}

bool SignClause(Entry& entry, unsigned index, const uint256& msg, Bytes& sig, std::string& error)
{
    sig.clear();
    if (index >= entry.clauses.size()) {
        error = "Bad clause";
        return false;
    }
    const Clause& c = entry.clauses[index];
    CKey key;
    if (!Secret(c.anchor, key)) {
        error = pwalletMain->IsLocked() ? "Wallet is locked" : "Wallet key for this P2MR key is missing";
        return false;
    }
    int counter = -1;
    if (c.suite == dipsign::SUITE_SHRINCS && entry.UsesStateful()) {
        // Several plans and payments can use one key: take the newest counter.
        Entry stored;
        if (LoadEntry(entry.Root(), stored) && stored.nextCounter > entry.nextCounter) entry.nextCounter = stored.nextCounter;
    }
    if (c.suite == dipsign::SUITE_SHRINCS && entry.UsesStateful() &&
        entry.nextCounter < dipsign::SHRINCS_STATEFUL_CAPACITY) {
        // Reserve the leaf durably before it is used: in wallet.dat and in a
        // marker outside it, so restoring an older wallet.dat on this data
        // directory cannot reuse a position. Used markers are skipped.
        while (entry.nextCounter < dipsign::SHRINCS_STATEFUL_CAPACITY) {
            const uint32_t candidate = entry.nextCounter;
            const auto result = ReservePosition(c.pub, candidate);
            if (result == Reservation::Error) {
                error = "Could not write the SHRINCS reservation marker";
                return false;
            }
            ++entry.nextCounter;
            if (result == Reservation::Reserved) {
                counter = candidate;
                break;
            }
        }
        if (!StoreEntry(entry)) {
            error = "Could not reserve the stateful SHRINCS position";
            return false;
        }
    }
    if (!dipsign::Sign((dipsign::Suite)c.suite, key.begin(), c.pub, msg, counter, sig)) {
        error = "Signing or signature self-check failed";
        return false;
    }
    return true;
}

std::string EncodeAddress(const uint256& root)
{
    const std::string hrp = Hrp();
    std::vector<unsigned char> data{2};
    int acc = 0, bits = 0;
    for (unsigned char b : root) {
        acc = ((acc << 8) | b) & 0xfff;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            data.push_back((acc >> bits) & 31);
        }
    }
    if (bits) data.push_back((acc << (5 - bits)) & 31);
    uint32_t check = 1;
    for (char c : hrp) check = DipPolymod(check, c >> 5);
    check = DipPolymod(check, 0);
    for (char c : hrp) check = DipPolymod(check, c & 31);
    for (unsigned char v : data) check = DipPolymod(check, v);
    for (int i = 0; i < 6; ++i) check = DipPolymod(check, 0);
    check ^= 0x2bc830a3;
    static const char* alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::string out = hrp + "1";
    for (unsigned char v : data) out += alphabet[v];
    for (int i = 0; i < 6; ++i) out += alphabet[(check >> (5 * (5 - i))) & 31];
    return out;
}

bool DecodeAddress(const std::string& text, CScript& script)
{
    std::string lower;
    bool lowerSeen = false, upperSeen = false;
    for (char c : text) {
        if (c >= 'a' && c <= 'z') lowerSeen = true;
        if (c >= 'A' && c <= 'Z') { upperSeen = true; c += 'a' - 'A'; }
        lower += c;
    }
    if (lowerSeen && upperSeen) return false;
    const std::string hrp = Hrp();
    if (lower.size() != hrp.size() + 1 + 59 || lower.compare(0, hrp.size() + 2, hrp + "1z")) return false;
    static const char* alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint32_t check = 1;
    for (char c : hrp) check = DipPolymod(check, c >> 5);
    check = DipPolymod(check, 0);
    for (char c : hrp) check = DipPolymod(check, c & 31);
    std::vector<unsigned char> root;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = hrp.size() + 1; i < lower.size(); ++i) {
        const char* p = strchr(alphabet, lower[i]);
        if (!p || !*p) return false;
        check = DipPolymod(check, p - alphabet);
        if (i == hrp.size() + 1 || i >= lower.size() - 6) continue;
        acc = ((acc << 5) | (p - alphabet)) & 0xfff;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            root.push_back((acc >> bits) & 0xff);
        }
    }
    if (check != 0x2bc830a3 || root.size() != 32 || (acc & ((1 << bits) - 1))) return false;
    script = CScript() << OP_2 << root;
    return true;
}

bool SignP2MRInput(CMutableTransaction& tx, const CCoinsViewCache& view, unsigned i, std::string& error)
{
    for (const CTxIn& in : tx.vin) {
        const CCoins* coins = view.AccessCoins(in.prevout.hash);
        if (!coins || !coins->IsAvailable(in.prevout.n)) {
            error = "P2MR signing needs every previous output (amount and script)";
            return false;
        }
    }
    const CScript& script = view.GetOutputFor(tx.vin[i]).scriptPubKey;
    if (!dip::IsRoot(script)) {
        error = "Not a P2MR input";
        return false;
    }
    uint256 root;
    std::copy(script.begin() + 2, script.end(), root.begin());
    Entry entry;
    if (!LoadEntry(root, entry)) {
        // Keep a witness made by another signer if it verifies.
        dip::Digests check;
        int64_t cost = 0;
        if (!tx.vin[i].scriptWitness.IsNull() &&
            dip::Native(CTransaction(tx), view, i, check, cost, true, false)) return true;
        error = "P2MR key not in this wallet";
        return false;
    }
    if (!tx.vin[i].scriptSig.empty()) {
        error = "P2MR input must have an empty scriptSig";
        return false;
    }
    const Bytes body = entry.Body();
    const CTransaction unsigned_tx(tx);
    dip::Digests digests;
    const uint256 spend = digests.Spend(unsigned_tx, view, i, root, nullptr);
    std::vector<Bytes> stack{Bytes()};
    for (unsigned j = 0; j < entry.clauses.size(); ++j) {
        const Clause& c = entry.clauses[j];
        dip::Buffer b;
        b << uint8_t(c.suite) << uint8_t(j) << dip::Key(c.suite, c.pub) << spend;
        Bytes sig;
        if (!SignClause(entry, j, dip::Hash256(b, "DogePQ/SegWitSign/v1"), sig, error)) return false;
        Bytes item{0};
        item.insert(item.end(), c.pub.begin(), c.pub.end());
        item.insert(item.end(), sig.begin(), sig.end());
        stack.push_back(item);
    }
    stack.push_back(body);
    stack.push_back(Bytes{0xd3});
    tx.vin[i].scriptWitness.stack = stack;

    // Check the whole input with the node's own P2MR rules.
    const CTransaction signed_tx(tx);
    dip::Digests check;
    int64_t cost = 0;
    if (!dip::Native(signed_tx, view, i, check, cost, true, false)) {
        error = "Signed P2MR input failed verification";
        return false;
    }
    return true;
}

namespace {
// Worst-case witness bytes for one input of `entry` (stateless SHRINCS).
size_t WitnessSize(const Entry& entry)
{
    size_t size = 1 + 1 + 1 + entry.Body().size() + 2; // count, hash type, body, control
    for (const Clause& c : entry.clauses) {
        const size_t sig = c.suite == dipsign::SUITE_SHRINCS ? 5777 : c.suite == dipsign::SUITE_P521 ? 132 : 1280;
        const size_t item = 1 + c.pub.size() + sig;
        size += GetSizeOfCompactSize(item) + item;
    }
    return size;
}
} // namespace

bool CreateSend(const std::vector<std::pair<CScript, CAmount> >& recipients,
                CMutableTransaction& tx, CAmount& fee, std::string& error, bool sign)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    CAmount target = 0;
    tx = CMutableTransaction();
    // Cheap checks first: a transaction the node would reject must not use
    // a change key or a stateful SHRINCS position.
    for (const auto& r : recipients) {
        if (r.second <= 0 || !MoneyRange(r.second)) {
            error = "Invalid amount";
            return false;
        }
        error = CheckOutput(r.first);
        if (!error.empty()) return false;
        tx.vout.push_back(CTxOut(r.second, r.first));
        if (tx.vout.back().IsDust(nHardDustLimit)) {
            error = "Amount is too small (dust)";
            return false;
        }
        target += r.second;
        if (!MoneyRange(target)) {
            error = "Invalid amount";
            return false;
        }
    }
    if (tx.vout.empty()) {
        error = "No recipients";
        return false;
    }
    std::vector<Unspent> coins = ListUnspent(1, false);
    std::sort(coins.begin(), coins.end(), [](const Unspent& a, const Unspent& b) {
        return a.txout.nValue > b.txout.nValue;
    });
    CAmount selected = 0;
    size_t witness = 2; // marker and flag
    std::vector<Entry> entries;
    fee = 0;
    for (const Unspent& u : coins) {
        uint256 root;
        std::copy(u.txout.scriptPubKey.begin() + 2, u.txout.scriptPubKey.end(), root.begin());
        Entry e;
        if (!LoadEntry(root, e)) continue;
        tx.vin.push_back(CTxIn(u.outpoint));
        selected += u.txout.nValue;
        witness += WitnessSize(e);
        // Size with a P2MR change output (8 + 1 + 34 bytes).
        const size_t stripped = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) + 43;
        const size_t vsize = (stripped * 4 + witness + 3) / 4;
        fee = CWallet::GetMinimumFee(tx, vsize, nTxConfirmTarget, mempool);
        if (selected >= target + fee) break;
    }
    if (selected < target + fee) {
        error = "Insufficient P2MR funds";
        return false;
    }
    const CAmount change = selected - target - fee;
    if (maxTxFee > 0 && fee + (change <= nDustLimit ? change : 0) > maxTxFee) {
        error = "The fee is higher than the maximum fee (-maxtxfee)";
        return false;
    }
    if (!sign) {
        // Fee preview: reserve no change key and use no signature position.
        if (change <= nDustLimit) fee += change;
        return true;
    }
    if (change > nDustLimit) {
        Entry e;
        if (!NewEntry("B", "change", false, e, error)) return false;
        const uint256 root = e.Root();
        tx.vout.push_back(CTxOut(change, CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end())));
    } else {
        fee += change;
    }
    CCoinsViewCache view(pcoinsTip);
    for (unsigned i = 0; i < tx.vin.size(); ++i)
        if (!SignP2MRInput(tx, view, i, error)) return false;
    return true;
}

bool CommitSend(const CMutableTransaction& mtx, std::string& error)
{
    AssertLockHeld(cs_main);
    CTransactionRef tx(MakeTransactionRef(mtx));
    CValidationState state;
    bool missing = false;
    if (!AcceptToMemoryPool(mempool, state, tx, false, &missing, NULL, false, maxTxFee)) {
        error = missing ? "Missing inputs" : strprintf("Rejected: %s", state.GetRejectReason());
        return false;
    }
    if (g_connman) {
        CInv inv(MSG_TX, tx->GetHash());
        g_connman->ForEachNode([&inv](CNode* node) { node->PushInventory(inv); });
    }
    return true;
}

UniValue EntryToJSON(const Entry& entry)
{
    const uint256 root = entry.Root();
    UniValue o(UniValue::VOBJ);
    if (entry.purpose == "receive") o.pushKV("address", EncodeAddress(root));
    o.pushKV("root", HexStr(root.begin(), root.end()));
    CScript script = CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
    o.pushKV("scriptPubKey", HexStr(script.begin(), script.end()));
    o.pushKV("policy", entry.policy);
    o.pushKV("purpose", entry.purpose);
    if (entry.seedIndex >= 0)
        o.pushKV("seed_path", dipseed::Path(entry.seedAccount, entry.policy, entry.purpose, entry.seedIndex));
    o.pushKV("stateful", entry.UsesStateful());
    if (entry.UsesStateful()) o.pushKV("stateful_remaining", StatefulRemaining(entry));
    UniValue keys(UniValue::VARR);
    for (const Clause& c : entry.clauses) {
        UniValue k(UniValue::VOBJ);
        k.pushKV("suite", (int)c.suite);
        k.pushKV("algorithm", SuiteName(c.suite));
        k.pushKV("pubkey", HexStr(c.pub));
        k.pushKV("anchor", HexStr(c.anchor.begin(), c.anchor.end()));
        keys.push_back(k);
    }
    o.pushKV("keys", keys);
    return o;
}

bool P2MRConfirmed()
{
    AssertLockHeld(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    return tip && IsWitnessEnabled(tip->pprev, Params().GetConsensus(tip->nHeight));
}

namespace {

UniValue getnewp2mraddress(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "getnewp2mraddress ( \"policy\" {\"stateful\":bool} )\n"
            "\nCreate a P2MR address (DIP-P2MR). With a P2MR seed (setp2mrseed) the keys come from the seed\n"
            "words; without one they come from new wallet keys: back up the wallet afterwards.\n"
            "Wallet encryption covers the post-quantum keys. A stateful key always gets a new seed index.\n"
            "Only available once P2MR is enforced on this network.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"policy\"     (string, optional, default=\"D\") A (P-521), B (SHRINCS), C (Falcon-1024) or D (SHRINCS and Falcon-1024)\n"
            "2. options       (object, optional)\n"
            "   {\"stateful\": bool}  Allow stateful SHRINCS for B or D (default false). Restoring an older\n"
            "                       backup can reuse a stateful position. Stateless signing is the safe default.\n"
            "\nResult: the key description (address, root, scriptPubKey, keys)\n"
            "\nExamples:\n"
            + HelpExampleCli("getnewp2mraddress", "\"D\""));
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (!P2MRConfirmed())
        throw JSONRPCError(RPC_MISC_ERROR, "P2MR is not active on this network. Do not issue P2MR addresses before activation.");
    EnsureWalletIsUnlocked();
    const std::string policy = request.params.size() > 0 && !request.params[0].isNull() ? request.params[0].get_str() : "D";
    bool stateful = false;
    if (request.params.size() > 1 && !request.params[1].isNull()) {
        const UniValue& v = find_value(request.params[1].get_obj(), "stateful");
        if (!v.isNull()) stateful = v.get_bool();
    }
    Entry entry;
    std::string error;
    if (!NewEntry(policy, "receive", stateful, entry, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    return EntryToJSON(entry);
}

UniValue listp2mraddresses(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error(
            "listp2mraddresses\n"
            "\nList the wallet's P2MR keys, including PSTB migration keys.\n");
    LOCK(pwalletMain->cs_wallet);
    UniValue out(UniValue::VARR);
    for (const Entry& e : ListEntries()) out.push_back(EntryToJSON(e));
    return out;
}

UniValue UnspentJSON(const COutPoint& p, const CTxOut& txout, int confirmations, bool coinbase, const Entry& e)
{
    const uint256 root = e.Root();
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", p.hash.GetHex());
    o.pushKV("vout", (int)p.n);
    if (e.purpose == "receive") o.pushKV("address", EncodeAddress(root));
    o.pushKV("policy", e.policy);
    o.pushKV("purpose", e.purpose);
    o.pushKV("scriptPubKey", HexStr(txout.scriptPubKey.begin(), txout.scriptPubKey.end()));
    o.pushKV("amount", ValueFromAmount(txout.nValue));
    o.pushKV("confirmations", confirmations);
    o.pushKV("coinbase", coinbase);
    return o;
}

UniValue listp2mrunspent(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "listp2mrunspent ( minconf scan )\n"
            "\nList unspent outputs paying the wallet's P2MR keys.\n"
            "Spend them with sendp2mr, or createrawtransaction and signrawtransaction.\n"
            "\nArguments:\n"
            "1. minconf    (numeric, optional, default=1)\n"
            "2. scan       (boolean, optional, default=false) Scan the whole UTXO set instead of the\n"
            "              wallet, for outputs received before the wallet knew the key. Slow on mainnet.\n");
    const int minconf = request.params.size() > 0 && !request.params[0].isNull() ? request.params[0].get_int() : 1;
    const bool scan = request.params.size() > 1 && !request.params[1].isNull() && request.params[1].get_bool();
    std::map<uint256, Entry> mine;
    LOCK2(cs_main, pwalletMain->cs_wallet);
    for (const Entry& e : ListEntries()) mine[e.Root()] = e;
    auto entryFor = [&](const CScript& script) -> const Entry* {
        uint256 root;
        std::copy(script.begin() + 2, script.end(), root.begin());
        auto it = mine.find(root);
        return it == mine.end() ? nullptr : &it->second;
    };
    UniValue out(UniValue::VARR);
    if (!scan) {
        for (const Unspent& u : ListUnspent(minconf, true))
            if (const Entry* e = entryFor(u.txout.scriptPubKey))
                out.push_back(UnspentJSON(u.outpoint, u.txout, u.depth, u.coinbase, *e));
        return out;
    }
    FlushStateToDisk();
    const int height = chainActive.Height();
    std::unique_ptr<CCoinsViewCursor> cursor(pcoinsTip->Cursor());
    for (; cursor->Valid(); cursor->Next()) {
        uint256 txid;
        CCoins coins;
        if (!cursor->GetKey(txid) || !cursor->GetValue(coins)) continue;
        for (unsigned n = 0; n < coins.vout.size(); ++n) {
            const CTxOut& txout = coins.vout[n];
            if (txout.IsNull() || !dip::IsRoot(txout.scriptPubKey)) continue;
            const Entry* e = entryFor(txout.scriptPubKey);
            const int confirmations = height - (int)coins.nHeight + 1;
            if (!e || confirmations < minconf) continue;
            out.push_back(UnspentJSON(COutPoint(txid, n), txout, confirmations, coins.IsCoinBase(), *e));
        }
    }
    return out;
}

UniValue sendp2mr(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "sendp2mr {\"address\":amount,...}\n"
            "\nPay from the wallet's P2MR coins only. Change goes to a new policy B key.\n"
            "The fee is the wallet minimum fee for the worst-case (stateless) witness size.\n"
            "sendtoaddress and fundrawtransaction never select P2MR coins.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nResult: {txid, fee, hex}\n");
    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    std::vector<std::pair<CScript, CAmount> > recipients;
    const UniValue& outs = request.params[0].get_obj();
    for (const std::string& name : outs.getKeys()) {
        CScript script;
        if (!DecodeAddress(name, script)) {
            CBitcoinAddress address(name);
            if (!address.IsValid()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address: " + name);
            script = GetScriptForDestination(address.Get());
        }
        recipients.push_back(std::make_pair(script, AmountFromValue(outs[name])));
    }
    CMutableTransaction tx;
    CAmount fee;
    std::string error;
    if (!CreateSend(recipients, tx, fee, error) || !CommitSend(tx, error))
        throw JSONRPCError(RPC_WALLET_ERROR, error);
    UniValue o(UniValue::VOBJ);
    o.pushKV("txid", tx.GetHash().GetHex());
    o.pushKV("fee", ValueFromAmount(fee));
    o.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    return o;
}

const CRPCCommand commands[] = {
    //  category  name                 actor                okSafeMode
    {"wallet", "getnewp2mraddress", &getnewp2mraddress, true, {"policy", "options"}},
    {"wallet", "listp2mraddresses", &listp2mraddresses, true, {}},
    {"wallet", "listp2mrunspent", &listp2mrunspent, true, {"minconf", "scan"}},
    {"wallet", "sendp2mr", &sendp2mr, false, {"outputs"}},
};
} // namespace

void RegisterPSTBRPCCommands(CRPCTable& t); // pstbwallet.cpp

void RegisterRPCCommands(CRPCTable& t)
{
    // The DIP RPCs exist only where a DIP is scheduled (a regtest with
    // -p2mrheight; PSTB needs P2MR). Main and testnet never see them.
    if (!P2MRScheduled()) return;
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
    dipseed::RegisterRPCCommands(t);
    RegisterPSTBRPCCommands(t);
}
} // namespace dipwallet
