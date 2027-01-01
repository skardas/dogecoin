// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// P2MR keys from a BIP39 mnemonic ("DogePQ seed v1", shared with DogeGo).
//
//   seed   = BIP39(mnemonic, passphrase)                 (PBKDF2-HMAC-SHA512, 2048)
//   anchor = BIP32(seed) at m/44'/3'/account'/5'/policy'/purpose'/index'/clause'
//            policy A..D = 0..3; purpose receive 0, change 1,
//            pstb-migration 3 (2 and 4 are reserved)
//   keys   = the wallet's usual derivation from the anchor private key
//
// The same mnemonic gives the same P2MR addresses in Core and DogeGo.
#ifndef DOGECOIN_WALLET_DIPSEED_H
#define DOGECOIN_WALLET_DIPSEED_H

#include "pubkey.h"

#include <map>
#include <stdint.h>
#include <string>

class CExtKey;
class CKey;
class CRPCTable;

namespace dipseed {
// Lower-cases, collapses whitespace and checks words and checksum.
bool NormalizeMnemonic(const std::string& words, std::string& normalized, std::string& error);
// A fresh 24-word mnemonic from the strong RNG.
std::string NewMnemonic();
// BIP39 seed. The passphrase must be ASCII (no NFKD in this build).
bool MnemonicToSeed(const std::string& normalized, const std::string& passphrase, unsigned char seed[64], std::string& error);
// The account node m/44'/3'/account'/5' of a BIP39 seed.
void AccountNode(const unsigned char seed[64], uint32_t account, CExtKey& node);
// Anchor private key below an account node.
bool AnchorKey(const CExtKey& accountNode, unsigned policy, unsigned purpose, uint32_t index, unsigned clause, CKey& key);

int PolicyCode(const std::string& policy);   // -1 if unknown
int PurposeCode(const std::string& purpose); // -1 if unknown

// Wallet state (wallet.dat record "dipseed"). Require cs_wallet.
bool HaveSeed();
uint32_t Account();
// "policy/purpose" -> the next index that a new key of that kind gets.
// Restore look-ahead keys have an index at or past it.
std::map<std::string, uint32_t> NextIndexes();
// Reserve the next index of policy/purpose. False with an empty error if the
// wallet has no seed.
bool Reserve(const std::string& policy, const std::string& purpose, uint32_t& index, std::string& error);
// Derive the anchor of a clause and add its key to the wallet (encrypted
// with it). Requires an unlocked wallet.
bool Anchor(const std::string& policy, const std::string& purpose, uint32_t index, unsigned clause,
            CPubKey& anchor, std::string& error);
std::string Path(uint32_t account, const std::string& policy, const std::string& purpose, uint32_t index);

struct SetupResult {
    std::string mnemonic;              // set only when a new mnemonic was created
    int recovered = 0;                 // keys up to the last used one
    std::map<std::string, uint32_t> next;
};
// Set the wallet's seed: create a mnemonic (empty `words`) or recover one.
// Requires cs_main, cs_wallet and an unlocked wallet. Used by setp2mrseed
// and the GUI.
bool Setup(const std::string& words, const std::string& passphrase, uint32_t account, int gap, bool rescan,
           SetupResult& result, std::string& error);

void RegisterRPCCommands(CRPCTable& t);
} // namespace dipseed

#endif // DOGECOIN_WALLET_DIPSEED_H
