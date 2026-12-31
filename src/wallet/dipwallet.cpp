// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#include "wallet/dipwallet.h"

#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "core_io.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/db.h"
#include "wallet/dipsign.h"
#include "wallet/wallet.h"

#include <memory>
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

class DipDB : public CDB
{
public:
    DipDB() : CDB(pwalletMain->strWalletFile, "r+", true) {}
    bool Put(const Entry& e) { return Write(std::make_pair(std::string(RECORD), e.Root()), e); }
    bool Get(const uint256& root, Entry& e) { return Read(std::make_pair(std::string(RECORD), root), e); }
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

bool Secret(const CPubKey& anchor, CKey& key)
{
    return pwalletMain->GetKey(anchor.GetID(), key) && key.IsValid() && key.size() == 32;
}

const char* Hrp()
{
    const std::string net = Params().NetworkIDString();
    return net == "main" ? "doge" : net == "test" ? "tdge" : "dcrt";
}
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

bool NewEntry(const std::string& policy, const std::string& purpose, bool stateful, Entry& entry, std::string& error)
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
    // One anchor per clause keeps the keys of policy D independent.
    for (unsigned char suite : suites) {
        Clause c;
        c.suite = suite;
        c.anchor = pwalletMain->GenerateNewKey();
        CKey key;
        if (!Secret(c.anchor, key) || !dipsign::DerivePublicKey((dipsign::Suite)suite, key.begin(), c.pub)) {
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
    return ok && bitdb.dbenv->log_flush(nullptr) == 0;
}

std::vector<Entry> ListEntries()
{
    DipDB db;
    return db.All();
}

bool SignClause(Entry& entry, unsigned index, const uint256& msg, Bytes& sig, std::string& error)
{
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
    if (c.suite == dipsign::SUITE_SHRINCS && entry.stateful &&
        entry.nextCounter < dipsign::SHRINCS_STATEFUL_CAPACITY) {
        // Reserve the leaf durably before it is used.
        counter = entry.nextCounter++;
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
    o.pushKV("stateful", entry.stateful);
    if (entry.stateful) {
        const uint32_t used = std::min(entry.nextCounter, dipsign::SHRINCS_STATEFUL_CAPACITY);
        o.pushKV("stateful_remaining", (int)(dipsign::SHRINCS_STATEFUL_CAPACITY - used));
    }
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

namespace {
bool P2MRConfirmed()
{
    AssertLockHeld(cs_main);
    const CBlockIndex* tip = chainActive.Tip();
    return tip && IsWitnessEnabled(tip->pprev, Params().GetConsensus(tip->nHeight));
}

UniValue getnewp2mraddress(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 2)
        throw std::runtime_error(
            "getnewp2mraddress ( \"policy\" {\"stateful\":bool} )\n"
            "\nCreate a P2MR address (DIP-P2MR) whose keys are derived from new wallet keys.\n"
            "Wallet encryption and backups cover the post-quantum keys. Back up the wallet afterwards.\n"
            "Only available once P2MR is enforced on this network.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"policy\"     (string, optional, default=\"B\") A (P-521), B (SHRINCS), C (Falcon-1024) or D (SHRINCS and Falcon-1024)\n"
            "2. options       (object, optional)\n"
            "   {\"stateful\": bool}  Allow stateful SHRINCS signatures (default false). Restoring an older\n"
            "                       backup can reuse a stateful position. Stateless signing is the safe default.\n"
            "\nResult: the key description (address, root, scriptPubKey, keys)\n"
            "\nExamples:\n"
            + HelpExampleCli("getnewp2mraddress", "\"D\""));
    LOCK2(cs_main, pwalletMain->cs_wallet);
    if (!P2MRConfirmed())
        throw JSONRPCError(RPC_MISC_ERROR, "P2MR is not active on this network. Do not issue P2MR addresses before activation.");
    EnsureWalletIsUnlocked();
    const std::string policy = request.params.size() > 0 && !request.params[0].isNull() ? request.params[0].get_str() : "B";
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
            "\nList the wallet's P2MR keys, including PMKB and PSTB migration and refund keys.\n");
    LOCK(pwalletMain->cs_wallet);
    UniValue out(UniValue::VARR);
    for (const Entry& e : ListEntries()) out.push_back(EntryToJSON(e));
    return out;
}

UniValue listp2mrunspent(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 1)
        throw std::runtime_error(
            "listp2mrunspent ( minconf )\n"
            "\nScan the confirmed UTXO set for outputs paying the wallet's P2MR keys.\n"
            "Spend them with createrawtransaction and signrawtransaction.\n"
            "\nArguments:\n"
            "1. minconf    (numeric, optional, default=1)\n");
    const int minconf = request.params.size() > 0 && !request.params[0].isNull() ? request.params[0].get_int() : 1;
    std::map<uint256, Entry> mine;
    {
        LOCK(pwalletMain->cs_wallet);
        for (const Entry& e : ListEntries()) mine[e.Root()] = e;
    }
    LOCK(cs_main);
    FlushStateToDisk();
    const int height = chainActive.Height();
    UniValue out(UniValue::VARR);
    std::unique_ptr<CCoinsViewCursor> cursor(pcoinsTip->Cursor());
    for (; cursor->Valid(); cursor->Next()) {
        uint256 txid;
        CCoins coins;
        if (!cursor->GetKey(txid) || !cursor->GetValue(coins)) continue;
        for (unsigned n = 0; n < coins.vout.size(); ++n) {
            const CTxOut& out_n = coins.vout[n];
            if (out_n.IsNull() || !dip::IsRoot(out_n.scriptPubKey)) continue;
            uint256 root;
            std::copy(out_n.scriptPubKey.begin() + 2, out_n.scriptPubKey.end(), root.begin());
            auto it = mine.find(root);
            const int confirmations = height - (int)coins.nHeight + 1;
            if (it == mine.end() || confirmations < minconf) continue;
            UniValue o(UniValue::VOBJ);
            o.pushKV("txid", txid.GetHex());
            o.pushKV("vout", (int)n);
            if (it->second.purpose == "receive") o.pushKV("address", EncodeAddress(root));
            o.pushKV("policy", it->second.policy);
            o.pushKV("purpose", it->second.purpose);
            o.pushKV("scriptPubKey", HexStr(out_n.scriptPubKey.begin(), out_n.scriptPubKey.end()));
            o.pushKV("amount", ValueFromAmount(out_n.nValue));
            o.pushKV("confirmations", confirmations);
            o.pushKV("coinbase", coins.IsCoinBase());
            out.push_back(o);
        }
    }
    return out;
}

const CRPCCommand commands[] = {
    //  category  name                 actor                okSafeMode
    {"wallet", "getnewp2mraddress", &getnewp2mraddress, true, {"policy", "options"}},
    {"wallet", "listp2mraddresses", &listp2mraddresses, true, {}},
    {"wallet", "listp2mrunspent", &listp2mrunspent, true, {"minconf"}},
};
} // namespace

void RegisterRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
}
} // namespace dipwallet
