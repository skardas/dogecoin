// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#include "wallet/dipseed.h"

#include "crypto/hmac_sha512.h"
#include "crypto/sha256.h"
#include "key.h"
#include "random.h"
#include "rpc/server.h"
#include "support/cleanse.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/bip39_english.h"
#include "wallet/db.h"
#include "wallet/dipwallet.h"
#include "wallet/wallet.h"

#include "dip.h"

#include <map>
#include <sstream>

#include <univalue.h>

bool EnsureWalletIsAvailable(bool avoidException);
void EnsureWalletIsUnlocked();
std::string HelpRequiringPassphrase();

namespace dipseed {
namespace {
const uint32_t HARDENED = 0x80000000;
const uint32_t COIN_TYPE = 3;
const uint32_t P2MR_BRANCH = 5;
const char RECORD[] = "dipseed";
const char* const POLICIES[] = {"A", "B", "C", "D"};
// Index 2 and index 4 were used by older drafts. Keep them unused so the
// other indexes do not move.
const char* const PURPOSES[] = {"receive", "change", nullptr, "pstb-migration", nullptr};

struct SeedState {
    int32_t version = 1;
    uint32_t account = 0;
    CPubKey accountPub; // key of m/44'/3'/account'/5', stored encrypted with the wallet
    ChainCode chaincode;
    std::map<std::string, uint32_t> next; // "policy/purpose" -> next index

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(account);
        READWRITE(accountPub);
        READWRITE(chaincode);
        READWRITE(next);
    }
};

class SeedDB : public CDB
{
public:
    SeedDB() : CDB(GetArg("-wallet", DEFAULT_WALLET_DAT), "r+", true) {}
    bool Put(const SeedState& s) { return Write(std::string(RECORD), s); }
    bool Get(SeedState& s) { return Read(std::string(RECORD), s); }
};

bool Load(SeedState& state)
{
    SeedDB db;
    return db.Get(state);
}

bool Store(const SeedState& state)
{
    bool ok;
    {
        SeedDB db;
        ok = db.Put(state);
    }
    return ok && bitdb.dbenv->log_flush(nullptr) == 0;
}

int WordIndex(const std::string& word)
{
    int lo = 0, hi = 2047; // the list is sorted
    while (lo <= hi) {
        const int mid = (lo + hi) / 2;
        const int c = word.compare(BIP39_ENGLISH[mid]);
        if (c == 0) return mid;
        if (c < 0) hi = mid - 1;
        else lo = mid + 1;
    }
    return -1;
}

std::string Encode(const unsigned char* entropy, size_t len)
{
    unsigned char hash[32];
    CSHA256().Write(entropy, len).Finalize(hash);
    std::vector<bool> bits;
    for (size_t i = 0; i < len; ++i)
        for (int b = 7; b >= 0; --b) bits.push_back((entropy[i] >> b) & 1);
    for (size_t b = 0; b < len * 8 / 32; ++b) bits.push_back((hash[b / 8] >> (7 - b % 8)) & 1);
    std::string out;
    for (size_t w = 0; w < bits.size() / 11; ++w) {
        int idx = 0;
        for (int b = 0; b < 11; ++b) idx = (idx << 1) | bits[w * 11 + b];
        if (!out.empty()) out += ' ';
        out += BIP39_ENGLISH[idx];
    }
    memory_cleanse(hash, sizeof(hash));
    return out;
}

bool AccountExtKey(const SeedState& state, CExtKey& node)
{
    CKey key;
    if (!pwalletMain->GetKey(state.accountPub.GetID(), key)) return false;
    node = CExtKey();
    node.nDepth = 4;
    node.nChild = HARDENED | P2MR_BRANCH;
    node.chaincode = state.chaincode;
    node.key = key;
    return true;
}

UniValue setp2mrseed(const JSONRPCRequest& request);
} // namespace

int PolicyCode(const std::string& policy)
{
    for (int i = 0; i < 4; ++i)
        if (policy == POLICIES[i]) return i;
    return -1;
}

int PurposeCode(const std::string& purpose)
{
    for (int i = 0; i < 5; ++i)
        if (PURPOSES[i] && purpose == PURPOSES[i]) return i;
    return -1;
}

bool NormalizeMnemonic(const std::string& words, std::string& normalized, std::string& error)
{
    std::istringstream in(words);
    std::vector<int> idx;
    normalized.clear();
    std::string w;
    while (in >> w) {
        for (char& c : w) c = tolower((unsigned char)c);
        const int i = WordIndex(w);
        if (i < 0) {
            error = "Unknown seed word: " + w;
            return false;
        }
        idx.push_back(i);
        if (!normalized.empty()) normalized += ' ';
        normalized += w;
    }
    if (idx.size() < 12 || idx.size() > 24 || idx.size() % 3 != 0) {
        error = "Seed words: use 12, 15, 18, 21 or 24 words";
        return false;
    }
    const size_t totalBits = idx.size() * 11, checkBits = totalBits / 33, entBytes = (totalBits - checkBits) / 8;
    std::vector<unsigned char> ent(entBytes, 0);
    for (size_t b = 0; b < entBytes * 8; ++b)
        if ((idx[b / 11] >> (10 - b % 11)) & 1) ent[b / 8] |= 0x80 >> (b % 8);
    const bool ok = Encode(ent.data(), ent.size()) == normalized;
    memory_cleanse(ent.data(), ent.size());
    if (!ok) error = "The seed words are not right (checksum mismatch). Check each word and the order.";
    return ok;
}

std::string NewMnemonic()
{
    unsigned char entropy[32];
    GetStrongRandBytes(entropy, sizeof(entropy));
    const std::string out = Encode(entropy, sizeof(entropy));
    memory_cleanse(entropy, sizeof(entropy));
    return out;
}

bool MnemonicToSeed(const std::string& normalized, const std::string& passphrase, unsigned char seed[64], std::string& error)
{
    for (unsigned char c : passphrase) {
        if (c >= 0x80) {
            error = "The seed passphrase must use ASCII characters only";
            return false;
        }
    }
    const std::string salt = "mnemonic" + passphrase;
    const unsigned char* pw = (const unsigned char*)normalized.data();
    unsigned char u[64];
    const unsigned char block[4] = {0, 0, 0, 1};
    CHMAC_SHA512(pw, normalized.size()).Write((const unsigned char*)salt.data(), salt.size()).Write(block, 4).Finalize(u);
    memcpy(seed, u, 64);
    for (int i = 1; i < 2048; ++i) {
        CHMAC_SHA512(pw, normalized.size()).Write(u, 64).Finalize(u);
        for (int j = 0; j < 64; ++j) seed[j] ^= u[j];
    }
    memory_cleanse(u, sizeof(u));
    return true;
}

void AccountNode(const unsigned char seed[64], uint32_t account, CExtKey& node)
{
    CExtKey k;
    k.SetMaster(seed, 64);
    const uint32_t path[] = {HARDENED | 44, HARDENED | COIN_TYPE, HARDENED | account, HARDENED | P2MR_BRANCH};
    for (uint32_t child : path) {
        CExtKey next;
        k.Derive(next, child);
        k = next;
    }
    node = k;
}

bool AnchorKey(const CExtKey& accountNode, unsigned policy, unsigned purpose, uint32_t index, unsigned clause, CKey& key)
{
    if (index >= HARDENED) return false;
    CExtKey k = accountNode;
    const uint32_t path[] = {HARDENED | policy, HARDENED | purpose, HARDENED | index, HARDENED | clause};
    for (uint32_t child : path) {
        CExtKey next;
        if (!k.Derive(next, child)) return false;
        k = next;
    }
    key = k.key;
    return key.IsValid();
}

bool HaveSeed()
{
    SeedState state;
    return Load(state);
}

uint32_t Account()
{
    SeedState state;
    return Load(state) ? state.account : 0;
}

std::map<std::string, uint32_t> NextIndexes()
{
    SeedState state;
    return Load(state) ? state.next : std::map<std::string, uint32_t>();
}

bool Reserve(const std::string& policy, const std::string& purpose, uint32_t& index, std::string& error)
{
    error.clear();
    SeedState state;
    if (!Load(state)) return false;
    if (PolicyCode(policy) < 0 || PurposeCode(purpose) < 0) {
        error = "No seed path for " + policy + "/" + purpose;
        return false;
    }
    uint32_t& next = state.next[policy + "/" + purpose];
    index = next++;
    if (!Store(state)) {
        error = "Could not write wallet.dat";
        return false;
    }
    return true;
}

bool Anchor(const std::string& policy, const std::string& purpose, uint32_t index, unsigned clause,
            CPubKey& anchor, std::string& error)
{
    SeedState state;
    CExtKey node;
    CKey key;
    if (!Load(state) || !AccountExtKey(state, node)) {
        error = "P2MR seed unavailable (is the wallet unlocked?)";
        return false;
    }
    const int p = PolicyCode(policy), u = PurposeCode(purpose);
    if (p < 0 || u < 0 || !AnchorKey(node, p, u, index, clause, key)) {
        error = "Seed derivation failed";
        return false;
    }
    anchor = key.GetPubKey();
    if (!pwalletMain->HaveKey(anchor.GetID()) && !pwalletMain->AddKeyPubKey(key, anchor)) {
        error = "Could not add the anchor key to the wallet";
        return false;
    }
    return true;
}

std::string Path(uint32_t account, const std::string& policy, const std::string& purpose, uint32_t index)
{
    return strprintf("m/44'/3'/%u'/5'/%d'/%d'/%u'", account, PolicyCode(policy), PurposeCode(purpose), index);
}

namespace {
// Keys that a restore derives: receive and change of every policy and, in
// PSTB builds, the PSTB migration keys (policy B), so coins moved by a sweep
// are found again.
std::vector<std::pair<std::string, std::string> > RecoveredKinds()
{
    std::vector<std::pair<std::string, std::string> > kinds;
    for (const char* policy : POLICIES)
        for (const char* purpose : {"receive", "change"}) kinds.emplace_back(policy, purpose);
    if (dipwallet::PSTBEnabled()) kinds.emplace_back("B", "pstb-migration");
    return kinds;
}

// Seed-derived entries with a wallet transaction output.
std::map<std::string, int64_t> UsedIndexes()
{
    std::map<uint256, dipwallet::Entry> byRoot;
    for (const dipwallet::Entry& e : dipwallet::ListEntries())
        if (e.seedIndex >= 0) byRoot[e.Root()] = e;
    std::map<std::string, int64_t> used;
    for (const auto& item : pwalletMain->mapWallet) {
        for (const CTxOut& out : item.second.tx->vout) {
            if (!dip::IsRoot(out.scriptPubKey)) continue;
            uint256 root;
            std::copy(out.scriptPubKey.begin() + 2, out.scriptPubKey.end(), root.begin());
            auto it = byRoot.find(root);
            if (it == byRoot.end()) continue;
            const std::string k = it->second.policy + "/" + it->second.purpose;
            if (!used.count(k) || used[k] < it->second.seedIndex) used[k] = it->second.seedIndex;
        }
    }
    return used;
}

} // namespace

bool Setup(const std::string& words, const std::string& passphrase, uint32_t account, int gap, bool rescan,
           SetupResult& result, std::string& error)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pwalletMain->cs_wallet);
    result = SetupResult();
    if (pwalletMain->IsLocked()) {
        error = "Wallet is locked";
        return false;
    }
    if (account >= HARDENED || gap < 1 || gap > 1000) {
        error = "Invalid account or gap";
        return false;
    }
    if (HaveSeed()) {
        error = "This wallet already has a P2MR seed";
        return false;
    }
    const bool created = words.empty();
    std::string normalized;
    if (created) normalized = NewMnemonic();
    else if (!NormalizeMnemonic(words, normalized, error)) return false;
    unsigned char seed[64];
    if (!MnemonicToSeed(normalized, passphrase, seed, error)) return false;
    CExtKey node;
    AccountNode(seed, account, node);
    memory_cleanse(seed, sizeof(seed));

    SeedState state;
    state.account = account;
    state.accountPub = node.key.GetPubKey();
    state.chaincode = node.chaincode;
    if (!pwalletMain->HaveKey(state.accountPub.GetID()) && !pwalletMain->AddKeyPubKey(node.key, state.accountPub)) {
        error = "Could not store the seed key";
        return false;
    }
    if (!Store(state)) {
        error = "Could not write wallet.dat";
        return false;
    }
    if (rescan) {
        // Derive keys until `gap` unused ones follow the last used one.
        std::map<std::string, int64_t> derived;
        while (true) {
            const std::map<std::string, int64_t> used = UsedIndexes();
            bool more = false;
            for (const auto& kind : RecoveredKinds()) {
                const std::string k = kind.first + "/" + kind.second;
                const int64_t want = (used.count(k) ? used.at(k) + 1 : 0) + gap;
                for (int64_t i = derived[k]; i < want; ++i) {
                    dipwallet::Entry e;
                    if (!dipwallet::NewSeedEntry(kind.first, kind.second, false, (uint32_t)i, e, error)) return false;
                    more = true;
                }
                derived[k] = std::max(derived[k], want);
            }
            if (!more) break;
            pwalletMain->ScanForWalletTransactions(chainActive.Genesis(), true);
        }
        for (const auto& u : UsedIndexes()) {
            state.next[u.first] = u.second + 1;
            result.recovered += u.second + 1;
        }
        if (!Store(state)) {
            error = "Could not write wallet.dat";
            return false;
        }
    }
    if (created) result.mnemonic = normalized;
    result.next = state.next;
    return true;
}

namespace {
UniValue setp2mrseed(const JSONRPCRequest& request)
{
    if (!EnsureWalletIsAvailable(request.fHelp)) return NullUniValue;
    if (request.fHelp || request.params.size() > 3)
        throw std::runtime_error(
            "setp2mrseed ( \"mnemonic\" \"passphrase\" {\"account\":n,\"gap\":n,\"rescan\":bool} )\n"
            "\nDerive the wallet's new P2MR keys from a BIP39 mnemonic (DogePQ seed v1, shared with DogeGo):\n"
            "m/44'/3'/account'/5'/policy'/purpose'/index'/clause'. Without a mnemonic a new 24-word mnemonic\n"
            "is created and returned once: write it down. With a mnemonic, receive and change keys of every\n"
            "policy are recovered: `gap` unused keys past the last used one, then the chain is rescanned.\n"
            "Set once per wallet. Keys created before stay valid.\n"
            + HelpRequiringPassphrase() + "\n"
            "\nArguments:\n"
            "1. \"mnemonic\"    (string, optional) 12-24 English words; omit or \"\" to create one\n"
            "2. \"passphrase\"  (string, optional) BIP39 passphrase (ASCII), default \"\"\n"
            "3. options       (object, optional) account (default 0), gap (default 20, max 1000),\n"
            "                 rescan (default true with a mnemonic)\n"
            "\nResult: {\"mnemonic\" (only if created), \"account\", \"recovered\", \"next\"}\n"
            "\nExamples:\n"
            + HelpExampleCli("setp2mrseed", "") + HelpExampleCli("setp2mrseed", "\"abandon ... about\""));

    std::string words = request.params.size() > 0 && !request.params[0].isNull() ? request.params[0].get_str() : "";
    const std::string passphrase = request.params.size() > 1 && !request.params[1].isNull() ? request.params[1].get_str() : "";
    uint32_t account = 0;
    int gap = 20;
    bool rescan = !words.empty();
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        const UniValue& o = request.params[2].get_obj();
        if (!find_value(o, "account").isNull()) account = find_value(o, "account").get_int();
        if (!find_value(o, "gap").isNull()) gap = find_value(o, "gap").get_int();
        if (!find_value(o, "rescan").isNull()) rescan = find_value(o, "rescan").get_bool();
    }
    if (account >= HARDENED) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid account");
    if (gap < 1 || gap > 1000) throw JSONRPCError(RPC_INVALID_PARAMETER, "gap must be 1-1000");

    LOCK2(cs_main, pwalletMain->cs_wallet);
    EnsureWalletIsUnlocked();
    SetupResult result;
    std::string error;
    if (!Setup(words, passphrase, account, gap, rescan, result, error)) throw JSONRPCError(RPC_WALLET_ERROR, error);
    UniValue out(UniValue::VOBJ);
    if (!result.mnemonic.empty()) out.pushKV("mnemonic", result.mnemonic);
    out.pushKV("account", (int64_t)account);
    out.pushKV("recovered", result.recovered);
    UniValue next(UniValue::VOBJ);
    for (const auto& n : result.next) next.pushKV(n.first, (int64_t)n.second);
    out.pushKV("next", next);
    return out;
}

const CRPCCommand commands[] = {
    //  category  name           actor          okSafeMode
    {"wallet", "setp2mrseed", &setp2mrseed, false, {"mnemonic", "passphrase", "options"}},
};
} // namespace

void RegisterRPCCommands(CRPCTable& t)
{
    for (const CRPCCommand& c : commands) t.appendCommand(c.name, &c);
}
} // namespace dipseed
