// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Core wallet support for DIP P2MR keys. Post-quantum secrets are derived
// from ordinary wallet keys ("anchors"), so wallet encryption, walletlock and
// wallet.dat backups cover them. Only public metadata and the stateful
// SHRINCS counter are stored, in separate wallet.dat records.
#ifndef DOGECOIN_WALLET_DIPWALLET_H
#define DOGECOIN_WALLET_DIPWALLET_H

#include "amount.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "serialize.h"
#include "uint256.h"

#include <string>
#include <vector>

class CCoinControl;
class CDBEnv;
class CCoinsViewCache;
class CMutableTransaction;
class CRPCTable;
class CScript;
class UniValue;

namespace dipwallet {
typedef std::vector<unsigned char> Bytes;

struct Clause {
    unsigned char suite = 0;
    CPubKey anchor;
    Bytes pub;

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(suite);
        READWRITE(anchor);
        READWRITE(pub);
    }
};

// A single-leaf d2 policy key set. Also used for PSTB migration
// keys (policy B), which have no address of their own.
struct Entry {
    int32_t version = 2;
    std::string policy;
    std::string purpose;        // receive, change, pstb-migration
    std::vector<Clause> clauses;
    bool stateful = false;      // SHRINCS stateful signing allowed
    uint32_t nextCounter = 0;   // next unused stateful leaf, persisted before use
    int32_t seedIndex = -1;     // index on the dipseed path, or -1 (keypool anchors)
    uint32_t seedAccount = 0;

    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action)
    {
        READWRITE(version);
        READWRITE(policy);
        READWRITE(purpose);
        READWRITE(clauses);
        READWRITE(stateful);
        READWRITE(nextCounter);
        if (version >= 2) {
            READWRITE(seedIndex);
            READWRITE(seedAccount);
        }
    }

    // Old wallets could set this flag for a policy without SHRINCS.
    bool UsesStateful() const { return stateful && (policy == "B" || policy == "D"); }
    Bytes Body() const;
    uint256 Root() const;
};

// Create keys for policy A, B, C or D. Requires an unlocked wallet.
bool NewEntry(const std::string& policy, const std::string& purpose, bool stateful, Entry& entry, std::string& error);
// Create the keys at `index` of the wallet's P2MR seed (see dipseed.h).
bool NewSeedEntry(const std::string& policy, const std::string& purpose, bool stateful, uint32_t index,
                  Entry& entry, std::string& error);
bool LoadEntry(const uint256& root, Entry& entry);
bool StoreEntry(const Entry& entry);
std::vector<Entry> ListEntries();

// Sign clause `index` over a 32-byte signer digest. A stateful SHRINCS leaf is
// reserved and flushed to wallet.dat before signing; once exhausted, signing
// falls back to the stateless mode. The counter is read again from wallet.dat
// first, so every user of a key (several PSTB plans, payments) shares it.
bool SignClause(Entry& entry, unsigned index, const uint256& msg, Bytes& sig, std::string& error);
// Stateful signatures left for this key, or -1 for a stateless key.
int StatefulRemaining(const Entry& entry);

std::string EncodeAddress(const uint256& root);
bool DecodeAddress(const std::string& text, CScript& script);

// Sign input `i` if it spends a P2MR output of this wallet. Every input must
// be present in `view`. Returns false and sets `error` otherwise.
bool SignP2MRInput(CMutableTransaction& tx, const CCoinsViewCache& view, unsigned i, std::string& error);

UniValue EntryToJSON(const Entry& entry);
void RegisterRPCCommands(CRPCTable& t);

// True for a P2MR output paying one of this wallet's keys or a watched root.
// Used by CWallet::IsMine so balances and history include P2MR coins.
bool IsMineScript(const CScript& script);
// Track outputs that pay `root` although it is not a key of this wallet (PSTB
// commitments), so the wallet also sees a funding made by someone else.
// ListUnspent and CreateSend skip them. Branch modules add a source that
// lists such roots when the wallet reads its P2MR records.
void WatchRoot(const uint256& root);
void AddWatchSource(void (*source)(std::vector<uint256>& roots));

struct Unspent {
    COutPoint outpoint;
    CTxOut txout;
    int depth;
    bool coinbase;
};
// Wallet P2MR outputs that are unspent, mature and have >= minconf
// confirmations. Requires cs_main and cs_wallet.
std::vector<Unspent> ListUnspent(int minconf, bool includeLocked);

// A branch module may forbid some outputs in the next block (PSTB: no new
// P2PKH outputs from H_S). The rule returns an error, or "" if allowed.
// Requires cs_main.
void SetOutputRule(std::string (*rule)(const CScript& script));
std::string CheckOutput(const CScript& script);
// The same for coins spent by the legacy coin selection (PSTB: P2PKH coins
// move only by a sweep from H_S). Requires cs_main.
void SetInputRule(std::string (*rule)(const CScript& script));
std::string CheckInput(const CScript& script);
// A branch module may keep some wallet coins out of the legacy coin selection
// (PSTB migration locks). The filter returns 0 (no change), 1 (listed but not
// spendable) or 2 (skipped). Called from CWallet::AvailableCoins with cs_main
// and cs_wallet held.
void SetCoinFilter(int (*filter)(const COutPoint& p, const CScript& script));
int CoinFilter(const COutPoint& p, const CScript& script);
// Imports without a rescan leave the key's history unknown; a rescan from the
// genesis block makes it known again. Called by the import RPCs and
// CWallet::ScanForWalletTransactions.
void SetImportHooks(void (*onImport)(const CScript& script, bool rescanned), void (*onFullRescan)());
void NoteImport(const CScript& script, bool rescanned);
void NoteFullRescan();
// importmulti: adds the P2PKH scripts of the keys of one successful request.
void CollectImportedKeys(const UniValue& data, const UniValue& result, std::vector<CScript>& scripts);
// What the legacy coin selection (the Send tab) can spend now: no P2MR coins,
// no locked coins and no coins that the input rule refuses. `refused` gets
// the rule's message if it refused a coin. Requires cs_main and cs_wallet.
CAmount LegacySpendable(const CCoinControl* coinControl, std::string& refused);
// The first input or output of a legacy wallet transaction that the rules
// refuse, as a message, or "". Requires cs_main and cs_wallet.
std::string CheckLegacyTx(const CTransaction& tx);

// Build and sign a payment from wallet P2MR coins only. Change goes to a new
// policy B key. The legacy coin selection is not used. Outputs, amounts and
// the fee are checked before a change key or a signature position is used.
bool CreateSend(const std::vector<std::pair<CScript, CAmount> >& recipients,
                CMutableTransaction& tx, CAmount& fee, std::string& error, bool sign = true);
bool CommitSend(const CMutableTransaction& tx, std::string& error);

// True once P2MR is enforced at the next block. Requires cs_main.
bool P2MRConfirmed();

// The PSTB module calls EnablePSTB when it registers, so shared code (seed
// restore, GUI texts) can tell whether PSTB is built.
void EnablePSTB();
bool PSTBEnabled();

// Called once the wallet is loaded. Branch modules add their own hooks.
// It also checks that wallet.dat was last used in this data directory. A
// wallet.dat from a backup or another machine cannot know which stateful
// positions the old copy used after the copy was made, so its stateful keys
// then sign statelessly only (their remaining count becomes 0).
void AddLoadHook(void (*hook)());
void OnWalletLoaded();

// -salvagewallet (CWalletDB::Recover): aggressive Berkeley DB salvage, as in
// base, except on a regtest with a DIP height where an intact file gets a
// normal salvage. Aggressive salvage also returns deleted and half-written
// records from free space, for example a stale DIP record.
bool SalvageAggressive(CDBEnv& dbenv, const std::string& filename);
}

#endif
