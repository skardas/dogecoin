// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Copyright (c) 2018-2022 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_CONSENSUS_H
#define BITCOIN_CONSENSUS_CONSENSUS_H

#include <stdint.h>

/** The maximum allowed size for a serialized block, in bytes (only for buffer size limits) */
static const unsigned int MAX_BLOCK_SERIALIZED_SIZE = 4000000;
/** The maximum allowed weight for a block, see BIP 141 (network rule) */
static const unsigned int MAX_BLOCK_WEIGHT = 4000000;
/** The maximum allowed size for a block excluding witness data, in bytes (network rule) */
static const unsigned int MAX_BLOCK_BASE_SIZE = 1000000;
/** The maximum allowed number of signature check operations in a block (network rule) */
static const int64_t MAX_BLOCK_SIGOPS_COST = 80000;

// Fixed-height P2MR regtest profile. Separate from legacy sigops and byte weight.
static const int64_t MAX_P2MR_INPUT_COST = 1425;
/** Legacy v1 per-input maximum: stateless KPFS, 50 + 2,650 + 125 + 750. */
static const int64_t MAX_LEGACY_P2MR_INPUT_COST = 3575;
static const int64_t MAX_P2MR_TX_COST = 20000;
static const int64_t MAX_P2MR_BLOCK_COST = 200000;

inline bool AddP2MRCost(int64_t& total, int64_t cost, int64_t limit)
{
    if (cost < 0 || total < 0 || total > limit || cost > limit - total) return false;
    total += cost;
    return true;
}

/** Flags for nSequence and nLockTime locks */
enum {
    /* Interpret sequence numbers as relative lock-time constraints. */
    LOCKTIME_VERIFY_SEQUENCE = (1 << 0),

    /* Use GetMedianTimePast() instead of nTime for end point timestamp. */
    LOCKTIME_MEDIAN_TIME_PAST = (1 << 1),
};

#endif // BITCOIN_CONSENSUS_CONSENSUS_H
