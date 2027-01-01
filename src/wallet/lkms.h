// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Legacy Key Migration Safety (LKMS): pure wallet rules, no locks and no
// globals. The wallet (lkmswallet.cpp) collects the facts; these functions
// turn them into coverage, exposure, group status and batches. The same rules
// are in wallet-vectors/coverage/coverage.py and DogeGo; wallet-vectors/coverage/pstb-coverage.json
// holds the shared cases.
//
// This is wallet policy only. Nodes accept every consensus-valid sweep, also
// one that leaves coins of its legacy key behind. These rules cannot stop
// another wallet that holds the same key.
#ifndef DOGECOIN_WALLET_LKMS_H
#define DOGECOIN_WALLET_LKMS_H

#include "amount.h"
#include "primitives/transaction.h"
#include "uint256.h"

#include <cstdint>
#include <string>
#include <vector>

namespace lkms {

enum class Form { COMPRESSED, UNCOMPRESSED };
enum class Signer { WALLET, EXTERNAL, NONE };
enum class Pending { NONE, RECEIVE, SPEND };

// One known P2PKH output of a legacy key (both address forms belong to one key).
struct Coin {
    COutPoint outpoint;
    std::string key;           // the key's ref (key_id, or "addr:<address>")
    Form form = Form::COMPRESSED;
    CAmount value = 0;
    int height = 0;            // confirmation height, 0 while unconfirmed
    bool coinbase = false;
    bool userLocked = false;   // lockunspent by the user, not a migration lock
    bool watchOnly = false;
    Signer signer = Signer::WALLET;
    Pending pending = Pending::NONE;
    bool conflicted = false;
};

struct Evidence {
    uint256 txid;
    std::string kind;          // wallet_spend, pstb_sweep, mempool, abandoned, reorged_out
};

struct Key {
    std::string ref;           // key_id (hex of the compressed public key) or "addr:<address>"
    std::vector<std::string> addresses; // [compressed, uncompressed], or the one known address
    bool pubkeyKnown = true;
    bool historyComplete = true;
    std::vector<Evidence> evidence;     // persistent, first seen first
};

struct Plan {
    std::string id;
    std::vector<COutPoint> inputs;
    bool active;
    Plan() : active(true) {}
    Plan(const std::string& i, const std::vector<COutPoint>& in, bool a) : id(i), inputs(in), active(a) {}
};

struct Exclusion {
    COutPoint outpoint;
    std::string reason;
};

struct Facts {
    bool synced = true;
    bool scanComplete = true;
    bool prunedHistory = false;
};

struct Chain {
    int tip = 0;
    int activationHeight = 0;  // H_S
    int commitHeight = 0;      // H_C
    int delay = 0;             // N
    int refundDelay = 0;
    int coinbaseMaturity = 0;
};

enum class FundingState { UNSPENT, SPENT_SWEEP, SPENT_REFUND, SPENT_OTHER, PENDING_SWEEP, PENDING_REFUND };
struct Funding {
    COutPoint outpoint;
    CAmount amount = 0;
    int height = 0;            // 0 while unconfirmed
    FundingState state = FundingState::UNSPENT;
    bool chosen = false;       // picked by the user
};

enum class Sweep { NONE, MEMPOOL, CONFIRMED, CONFLICTED };
struct Batch {
    std::string planId;
    std::vector<Funding> fundings;
    CAmount outputValue = 0;
    Sweep sweep = Sweep::NONE;
    bool templateValid = true;
    bool legacySpentElsewhere = false;
};

struct Group {
    bool present = false;
    bool cancelled = false;
    bool reorgPending = false;
    bool stateful = false;
    bool sizedForStateful = false;
    int statefulRemaining = 0;
    bool hasMaxFee = false;
    CAmount maxFee = 0;
    std::vector<Batch> batches;
};

struct Input {
    Chain chain;
    Facts facts;
    std::vector<Key> keys;
    std::vector<Coin> coins;
    std::vector<Plan> plans;
    std::vector<Exclusion> exclusions;
    bool hasTargets = false;   // else the group's plans, else all active plans
    std::vector<std::string> targets;
    Group group;
};

struct Uncovered {
    COutPoint outpoint;
    CAmount amount = 0;
    std::string reason;        // excluded, unconfirmed, locked_by_user, watch_only, not_in_plan
    std::string note;          // the recorded reason of an exclusion
};

struct PendingCoin {
    COutPoint outpoint;
    std::string kind;          // receive or spend
};

struct KeyReport {
    std::string keyId;
    std::vector<std::string> addresses;
    std::string coverage;      // complete, incomplete, unknown
    std::string exposure;      // known_exposed, no_known_exposure, unknown
    bool hasFirstExposed = false;
    uint256 firstExposed;
    int totalUtxos = 0;
    CAmount totalAmount = 0;
    int coveredUtxos = 0;
    CAmount coveredAmount = 0;
    int coveredByOtherPlans = 0;
    std::vector<Uncovered> uncovered;
    std::vector<COutPoint> immatureCoinbase, conflicted, lockedByUser, watchOnly;
    std::vector<PendingCoin> pending;
    bool scanComplete = true;
    std::vector<std::string> unknownReasons;
};

struct BatchReport {
    std::string planId;
    bool hasChosen = false;
    COutPoint chosen;
    bool released = false, funded = false, mature = false, ready = false;
    bool activation = false, coinbaseImmature = false, notOlder = false, templateValid = true;
    bool conflict = false, feeOver = false;
    bool hasFee = false;
    CAmount fee = 0;
    Sweep sweep = Sweep::NONE;
};

struct Summary {
    int legacyKeyCount = 0;
    int totalUtxos = 0, coveredUtxos = 0, uncoveredUtxos = 0;
    int coveragePercent = 100;
    int totalBatches = 0, fundedBatches = 0, matureBatches = 0, readyBatches = 0;
    std::string exposure, coverage;
    bool hasGroupStatus = false;
    std::string groupStatus;
    bool releaseReady = false;
    std::vector<std::string> blockingReasons;
};

struct Report {
    std::vector<KeyReport> keys;
    std::string coverage, exposure;
    Summary summary;
    std::vector<BatchReport> batches;
    std::vector<Coin> eligible; // in batch order
};

// Batch order: (confirmation height, txid as display hex, vout).
bool CoinLess(const Coin& a, const Coin& b);
bool TxidLess(const uint256& a, const uint256& b);
bool IsImmature(const Coin& coin, int nextHeight, int maturity);

Report Evaluate(const Input& in);
KeyReport EvaluateKey(const Input& in, const Key& key);
std::vector<Coin> Eligible(const Input& in);
// Usable for this batch's release, and the default choice (see coverage.py).
bool ChooseFunding(const Chain& chain, const std::vector<Funding>& fundings, const std::vector<Coin>& inputs,
                   Funding& out);

// Batch sizes. All numbers come from the node's own functions (see
// lkmswallet.cpp DeriveBatchParams); this file only adds them up.
struct BatchParams {
    int64_t maxWeight = 0;            // the standard transaction weight limit (inclusive)
    int64_t maxCost = 0;              // the per-transaction verification budget
    int64_t releaseCost = 0;          // the SHRINCS release signature's cost
    int64_t releaseWitnessBytes = 0;  // the commitment input's witness
    int64_t maxSigopsCost = 0;
    int64_t inputSigopsCost = 0;
    int64_t inputBytesCompressed = 0;
    int64_t inputBytesUncompressed = 0;
    CAmount feeRate = 0;              // koinu per 1000 vbytes
    CAmount minCommitment = 0;
    CAmount dust = 0;                 // the refund must leave at least this much
};
struct PlannedBatch {
    std::vector<size_t> coins;        // indexes into the planner's input
    int64_t weight = 0, vsize = 0, cost = 0;
    CAmount legacyTotal = 0, estFee = 0;
};
int64_t SweepWeight(size_t inputs, int64_t inputBytes, const BatchParams& p);
int64_t RefundVsize(const BatchParams& p);
CAmount EstimateCommitment(int64_t vsize, const BatchParams& p);
// Greedy: add coins in the given order while every limit holds, else start a
// new batch. `coins` must already be in batch order. False if one coin alone
// does not fit.
bool PlanBatches(const std::vector<Coin>& coins, const BatchParams& p, std::vector<PlannedBatch>& out,
                 std::string& error);

// group_id = SHA256(the legacy outpoints sorted in batch order without the
// height, 36-byte wire form each || migration root (32 bytes)), shown as hex
// in byte order.
std::string GroupId(std::vector<COutPoint> outpoints, const uint256& migrationRoot);

const char* FundingStateName(FundingState s);
const char* SweepName(Sweep s);
std::string OutpointText(const COutPoint& p);
} // namespace lkms

#endif
