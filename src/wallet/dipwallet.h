// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Core wallet support for DIP P2MR keys. Post-quantum secrets are derived
// from ordinary wallet keys ("anchors"), so wallet encryption, walletlock and
// wallet.dat backups cover them. Only public metadata and the stateful
// SHRINCS counter are stored, in separate wallet.dat records.
#ifndef DOGECOIN_WALLET_DIPWALLET_H
#define DOGECOIN_WALLET_DIPWALLET_H

#include "pubkey.h"
#include "serialize.h"
#include "uint256.h"

#include <string>
#include <vector>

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

// A single-leaf d2 policy key set. Also used for PMKB and PSTB migration and
// refund keys (policy B), which have no address of their own.
struct Entry {
    int32_t version = 1;
    std::string policy;
    std::string purpose;        // receive, pmkb, pstb-migration, pstb-refund
    std::vector<Clause> clauses;
    bool stateful = false;      // SHRINCS stateful signing allowed
    uint32_t nextCounter = 0;   // next unused stateful leaf, persisted before use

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
    }

    Bytes Body() const;
    uint256 Root() const;
};

// Create keys for policy A, B, C or D. Requires an unlocked wallet.
bool NewEntry(const std::string& policy, const std::string& purpose, bool stateful, Entry& entry, std::string& error);
bool LoadEntry(const uint256& root, Entry& entry);
bool StoreEntry(const Entry& entry);
std::vector<Entry> ListEntries();

// Sign clause `index` over a 32-byte signer digest. A stateful SHRINCS leaf is
// reserved and flushed to wallet.dat before signing; once exhausted, signing
// falls back to the stateless mode.
bool SignClause(Entry& entry, unsigned index, const uint256& msg, Bytes& sig, std::string& error);

std::string EncodeAddress(const uint256& root);
bool DecodeAddress(const std::string& text, CScript& script);

// Sign input `i` if it spends a P2MR output of this wallet. Every input must
// be present in `view`. Returns false and sets `error` otherwise.
bool SignP2MRInput(CMutableTransaction& tx, const CCoinsViewCache& view, unsigned i, std::string& error);

UniValue EntryToJSON(const Entry& entry);
void RegisterRPCCommands(CRPCTable& t);
}

#endif
