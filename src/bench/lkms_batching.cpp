// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Legacy Key Migration Safety: time the wallet's coverage check and the
// greedy batch planner for one legacy key with many coins. The coins are the
// synthetic coins of wallet-vectors/coverage/pstb-coverage.json ("lkms-utxo/i").
#include "bench.h"
#include "chainparams.h"
#include "crypto/sha256.h"
#include "util.h"
#include "utilstrencodings.h"
#include "wallet/lkms.h"
#include "wallet/lkmswallet.h"

#include <algorithm>
#include <string>
#include <vector>

namespace {
std::vector<lkms::Coin> Coins(size_t count, const std::string& key)
{
    std::vector<lkms::Coin> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const std::string tag = "lkms-utxo/" + std::to_string(i);
        unsigned char h[32];
        CSHA256().Write((const unsigned char*)tag.data(), tag.size()).Finalize(h);
        lkms::Coin c;
        c.outpoint = COutPoint(uint256S(HexStr(h, h + 32)), i % 3);
        c.key = key;
        c.height = 1 + (i * 7919) % 5000;
        c.value = 100000000 + i;
        c.form = i % 5 == 0 ? lkms::Form::UNCOMPRESSED : lkms::Form::COMPRESSED;
        out.push_back(c);
    }
    return out;
}

lkms::BatchParams Params()
{
    SelectParams(CBaseChainParams::REGTEST);
    ForceSetArg("-p2mrheight", "117");
    ForceSetArg("-pstbcommitheight", "118");
    ForceSetArg("-pstbheight", "130");
    // The node's own weight, cost and fee functions, as the wallet uses them.
    return lkmswallet::DeriveBatchParams(false, 0, 100000);
}

// Sort into batch order and split into sweeps.
void Plan(benchmark::State& state, size_t count)
{
    const lkms::BatchParams p = Params();
    const std::vector<lkms::Coin> coins = Coins(count, "k");
    while (state.KeepRunning()) {
        std::vector<lkms::Coin> sorted = coins;
        std::sort(sorted.begin(), sorted.end(), lkms::CoinLess);
        std::vector<lkms::PlannedBatch> parts;
        std::string error;
        if (!lkms::PlanBatches(sorted, p, parts, error)) throw std::runtime_error(error);
    }
}

// Coverage of one key whose coins are all in one active plan.
void Evaluate(benchmark::State& state, size_t count)
{
    Params();
    const std::string key = "02" + std::string(64, '1');
    lkms::Input in;
    in.chain.tip = 200;
    in.chain.activationHeight = 130;
    in.chain.commitHeight = 118;
    in.chain.delay = 10;
    in.chain.refundDelay = 300;
    in.chain.coinbaseMaturity = 60;
    lkms::Key k;
    k.ref = key;
    k.addresses = {"c", "u"};
    in.keys.push_back(k);
    in.coins = Coins(count, key);
    std::vector<COutPoint> ops;
    for (const lkms::Coin& c : in.coins) ops.push_back(c.outpoint);
    in.plans.push_back(lkms::Plan("p", ops, true));
    while (state.KeepRunning()) {
        const lkms::Report r = lkms::Evaluate(in);
        if (r.coverage != "complete") throw std::runtime_error("coverage");
    }
}

// Many keys with a few coins each, all in one active plan: the wallet-wide
// report (getlegacymigrationinfo) must not grow with keys x coins.
void EvaluateKeys(benchmark::State& state, size_t keys, size_t perKey)
{
    Params();
    lkms::Input in;
    in.chain.tip = 200;
    in.chain.activationHeight = 130;
    in.chain.commitHeight = 118;
    in.chain.delay = 10;
    in.chain.refundDelay = 300;
    in.chain.coinbaseMaturity = 60;
    in.coins = Coins(keys * perKey, "");
    std::vector<COutPoint> ops;
    for (size_t i = 0; i < in.coins.size(); ++i) {
        in.coins[i].key = "k" + std::to_string(i % keys);
        ops.push_back(in.coins[i].outpoint);
    }
    for (size_t k = 0; k < keys; ++k) {
        lkms::Key key;
        key.ref = "k" + std::to_string(k);
        key.addresses = {"c", "u"};
        in.keys.push_back(key);
    }
    in.plans.push_back(lkms::Plan("p", ops, true));
    while (state.KeepRunning()) {
        const lkms::Report r = lkms::Evaluate(in);
        if (r.coverage != "complete") throw std::runtime_error("coverage");
    }
}

void LKMSPlan1000(benchmark::State& state) { Plan(state, 1000); }
void LKMSPlan10000(benchmark::State& state) { Plan(state, 10000); }
void LKMSPlan100000(benchmark::State& state) { Plan(state, 100000); }
void LKMSEvaluate1000(benchmark::State& state) { Evaluate(state, 1000); }
void LKMSEvaluate10000(benchmark::State& state) { Evaluate(state, 10000); }
void LKMSEvaluate100000(benchmark::State& state) { Evaluate(state, 100000); }
void LKMSEvaluateKeys100x10(benchmark::State& state) { EvaluateKeys(state, 100, 10); }
void LKMSEvaluateKeys1000x10(benchmark::State& state) { EvaluateKeys(state, 1000, 10); }
void LKMSEvaluateKeys10000x10(benchmark::State& state) { EvaluateKeys(state, 10000, 10); }
} // namespace

BENCHMARK(LKMSPlan1000);
BENCHMARK(LKMSPlan10000);
BENCHMARK(LKMSPlan100000);
BENCHMARK(LKMSEvaluate1000);
BENCHMARK(LKMSEvaluate10000);
BENCHMARK(LKMSEvaluate100000);
BENCHMARK(LKMSEvaluateKeys100x10);
BENCHMARK(LKMSEvaluateKeys1000x10);
BENCHMARK(LKMSEvaluateKeys10000x10);
