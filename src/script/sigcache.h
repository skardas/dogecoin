// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_SIGCACHE_H
#define BITCOIN_SCRIPT_SIGCACHE_H

#include "script/interpreter.h"

#include <vector>

// DoS prevention: limit cache size to 32MB (over 1000000 entries on 64-bit
// systems). Due to how we count cache size, actual memory usage is slightly
// more (~32.25 MB)
static const unsigned int DEFAULT_MAX_SIG_CACHE_SIZE = 32;
// Maximum sig cache size allowed
static const int64_t MAX_MAX_SIG_CACHE_SIZE = 16384;

class CPubKey;

class CachingTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    bool store;
    bool legacyP2MR;

protected:
    // Separate the cryptographic operation from the bounded positive cache.
    virtual bool VerifyP2MRUncached(unsigned char suite, const std::vector<unsigned char>& pubkey,
                                   const std::vector<unsigned char>& sig, const uint256& msg) const;

public:
    CachingTransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amount, bool storeIn, PrecomputedTransactionData& txdataIn, bool legacyP2MRIn = false) :
        TransactionSignatureChecker(txToIn, nInIn, amount, txdataIn), store(storeIn), legacyP2MR(legacyP2MRIn) {}

    bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
    bool CheckP2MRSignature(unsigned char suite, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& sig, const uint256& msg) const;
};

void InitSignatureCache();

#endif // BITCOIN_SCRIPT_SIGCACHE_H
