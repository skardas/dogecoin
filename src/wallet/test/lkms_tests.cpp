// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Legacy Key Migration Safety: Core must reproduce every expected value of
// wallet-vectors/coverage/pstb-coverage.json (shared with DogeGo and coverage.py), and
// the batch planner must hold its limits from 1 to 100,000 coins.
#include "base58.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "crypto/sha256.h"
#include "key.h"
#include "primitives/transaction.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "wallet/lkms.h"
#include "wallet/lkmswallet.h"

#include "wallet/test/data/pstb_coverage.json.h"

#include <boost/test/unit_test.hpp>
#include <univalue.h>

#include <map>
#include <set>

namespace {
struct LkmsSetup : public BasicTestingSetup {
    LkmsSetup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};

UniValue Vectors()
{
    UniValue v;
    const std::string text(json_tests::pstb_coverage, json_tests::pstb_coverage + sizeof(json_tests::pstb_coverage));
    BOOST_REQUIRE(v.read(text));
    return v;
}

COutPoint Outpoint(const std::string& s)
{
    const size_t colon = s.find(':');
    return COutPoint(uint256S(s.substr(0, colon)), atoi(s.substr(colon + 1)));
}

uint256 RawHash(const std::string& hex)
{
    const std::vector<unsigned char> b = ParseHex(hex);
    uint256 h;
    std::copy(b.begin(), b.end(), h.begin());
    return h;
}

// secret = SHA256("lkms-fixture/" || seed); never a real key.
void SeedKey(const std::string& seed, CPubKey& compressed, CPubKey& uncompressed)
{
    const std::string msg = "lkms-fixture/" + seed;
    unsigned char secret[32];
    CSHA256().Write((const unsigned char*)msg.data(), msg.size()).Finalize(secret);
    CKey key;
    key.Set(secret, secret + 32, true);
    BOOST_REQUIRE(key.IsValid());
    compressed = key.GetPubKey();
    uncompressed = compressed;
    BOOST_REQUIRE(uncompressed.Decompress());
}

lkms::BatchParams Params(const UniValue& p)
{
    lkms::BatchParams b;
    b.maxWeight = find_value(p, "max_weight").get_int64();
    b.maxCost = find_value(p, "max_cost").get_int64();
    b.releaseCost = find_value(p, "release_cost").get_int64();
    b.releaseWitnessBytes = find_value(p, "release_witness_bytes").get_int64();
    b.maxSigopsCost = find_value(p, "max_sigops_cost").get_int64();
    b.inputSigopsCost = find_value(p, "input_sigops_cost").get_int64();
    b.inputBytesCompressed = find_value(p, "input_bytes_compressed").get_int64();
    b.inputBytesUncompressed = find_value(p, "input_bytes_uncompressed").get_int64();
    b.feeRate = find_value(p, "fee_rate").get_int64();
    b.minCommitment = find_value(p, "min_commitment").get_int64();
    b.dust = find_value(p, "dust").get_int64();
    return b;
}

lkms::FundingState FundingState(const std::string& s)
{
    if (s == "unspent") return lkms::FundingState::UNSPENT;
    if (s == "spent_sweep") return lkms::FundingState::SPENT_SWEEP;
    if (s == "spent_refund") return lkms::FundingState::SPENT_REFUND;
    if (s == "spent_other") return lkms::FundingState::SPENT_OTHER;
    if (s == "pending_sweep") return lkms::FundingState::PENDING_SWEEP;
    BOOST_REQUIRE(s == "pending_refund");
    return lkms::FundingState::PENDING_REFUND;
}

lkms::Input CaseInput(const UniValue& c, const std::map<std::string, std::string>& keyIds,
                      const std::map<std::string, std::vector<std::string> >& addresses)
{
    lkms::Input in;
    in.chain.tip = find_value(c, "tip").get_int();
    in.chain.activationHeight = find_value(c, "activation_height").get_int();
    in.chain.commitHeight = find_value(c, "commit_height").get_int();
    in.chain.delay = find_value(c, "delay").get_int();
    in.chain.refundDelay = find_value(c, "refund_delay").get_int();
    in.chain.coinbaseMaturity = find_value(c, "coinbase_maturity").get_int();
    const UniValue& facts = find_value(c, "facts");
    in.facts.synced = find_value(facts, "synced").get_bool();
    in.facts.scanComplete = find_value(facts, "scan_complete").get_bool();
    in.facts.prunedHistory = find_value(facts, "pruned_history").get_bool();
    // Refs in the file are seed names; Core reports the key_id.
    auto ref = [&](const std::string& r) { return keyIds.count(r) ? keyIds.at(r) : r; };
    const UniValue& keys = find_value(c, "keys");
    for (size_t i = 0; i < keys.size(); ++i) {
        lkms::Key k;
        const std::string r = find_value(keys[i], "ref").get_str();
        k.ref = ref(r);
        k.addresses = addresses.count(r) ? addresses.at(r) : std::vector<std::string>{r.substr(5)};
        k.pubkeyKnown = find_value(keys[i], "pubkey_known").get_bool();
        k.historyComplete = find_value(keys[i], "history_complete").get_bool();
        const UniValue& ev = find_value(keys[i], "exposure_evidence");
        for (size_t j = 0; j < ev.size(); ++j)
            k.evidence.push_back({uint256S(find_value(ev[j], "txid").get_str()), find_value(ev[j], "kind").get_str()});
        in.keys.push_back(k);
    }
    const UniValue& utxos = find_value(c, "utxos");
    for (size_t i = 0; i < utxos.size(); ++i) {
        const UniValue& u = utxos[i];
        lkms::Coin coin;
        coin.outpoint = Outpoint(find_value(u, "outpoint").get_str());
        coin.key = ref(find_value(u, "key").get_str());
        coin.form = find_value(u, "form").get_str() == "uncompressed" ? lkms::Form::UNCOMPRESSED : lkms::Form::COMPRESSED;
        coin.value = find_value(u, "value").get_int64();
        coin.height = find_value(u, "height").get_int();
        coin.coinbase = find_value(u, "coinbase").get_bool();
        coin.userLocked = find_value(u, "user_locked").get_bool();
        coin.watchOnly = find_value(u, "watch_only").get_bool();
        const std::string signer = find_value(u, "signer").get_str();
        coin.signer = signer == "none" ? lkms::Signer::NONE : signer == "external" ? lkms::Signer::EXTERNAL : lkms::Signer::WALLET;
        const UniValue& pending = find_value(u, "pending");
        coin.pending = pending.isNull() ? lkms::Pending::NONE : pending.get_str() == "spend" ? lkms::Pending::SPEND : lkms::Pending::RECEIVE;
        coin.conflicted = find_value(u, "conflicted").get_bool();
        in.coins.push_back(coin);
    }
    const UniValue& plans = find_value(c, "plans");
    for (size_t i = 0; i < plans.size(); ++i) {
        lkms::Plan p;
        p.id = find_value(plans[i], "id").get_str();
        p.active = find_value(plans[i], "active").get_bool();
        const UniValue& ins = find_value(plans[i], "inputs");
        for (size_t j = 0; j < ins.size(); ++j) p.inputs.push_back(Outpoint(ins[j].get_str()));
        in.plans.push_back(p);
    }
    const UniValue& ex = find_value(c, "exclusions");
    for (size_t i = 0; ex.isArray() && i < ex.size(); ++i)
        in.exclusions.push_back({Outpoint(find_value(ex[i], "outpoint").get_str()), find_value(ex[i], "reason").get_str()});
    const UniValue& targets = find_value(c, "target_plans");
    if (targets.isArray()) {
        in.hasTargets = true;
        for (size_t i = 0; i < targets.size(); ++i) in.targets.push_back(targets[i].get_str());
    }
    const UniValue& g = find_value(c, "group");
    if (g.isObject()) {
        in.group.present = true;
        in.group.cancelled = find_value(g, "cancelled").isTrue();
        in.group.reorgPending = find_value(g, "reorg_pending").isTrue();
        in.group.stateful = find_value(g, "stateful").isTrue();
        in.group.sizedForStateful = find_value(g, "sized_for_stateful").isTrue();
        if (find_value(g, "stateful_remaining").isNum()) in.group.statefulRemaining = find_value(g, "stateful_remaining").get_int();
        if (find_value(g, "max_fee").isNum()) {
            in.group.hasMaxFee = true;
            in.group.maxFee = find_value(g, "max_fee").get_int64();
        }
        const UniValue& batches = find_value(g, "batches");
        for (size_t i = 0; i < batches.size(); ++i) {
            const UniValue& b = batches[i];
            lkms::Batch batch;
            batch.planId = find_value(b, "plan_id").get_str();
            batch.outputValue = find_value(b, "output_value").get_int64();
            const UniValue& sweep = find_value(b, "sweep");
            const std::string s = sweep.isNull() ? "" : sweep.get_str();
            batch.sweep = s == "mempool" ? lkms::Sweep::MEMPOOL : s == "confirmed" ? lkms::Sweep::CONFIRMED
                        : s == "conflicted" ? lkms::Sweep::CONFLICTED : lkms::Sweep::NONE;
            batch.templateValid = find_value(b, "template_valid").get_bool();
            batch.legacySpentElsewhere = find_value(b, "legacy_spent_elsewhere").isTrue();
            const UniValue& fs = find_value(b, "fundings");
            for (size_t j = 0; j < fs.size(); ++j) {
                lkms::Funding f;
                f.outpoint = Outpoint(find_value(fs[j], "outpoint").get_str());
                f.amount = find_value(fs[j], "amount").get_int64();
                f.height = find_value(fs[j], "height").get_int();
                f.state = FundingState(find_value(fs[j], "state").get_str());
                f.chosen = find_value(fs[j], "chosen").isTrue();
                batch.fundings.push_back(f);
            }
            in.group.batches.push_back(batch);
        }
    }
    return in;
}

UniValue Strings(const std::vector<std::string>& v)
{
    UniValue a(UniValue::VARR);
    for (const std::string& s : v) a.push_back(s);
    return a;
}

UniValue Outpoints(const std::vector<COutPoint>& v)
{
    UniValue a(UniValue::VARR);
    for (const COutPoint& o : v) a.push_back(lkms::OutpointText(o));
    return a;
}

// The Core report in the fixture's field names.
UniValue KeyJSON(const lkms::KeyReport& k)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("key_id", k.keyId);
    o.pushKV("addresses", Strings(k.addresses));
    o.pushKV("coverage_status", k.coverage);
    o.pushKV("exposure_status", k.exposure);
    o.pushKV("first_exposed_txid", k.hasFirstExposed ? UniValue(k.firstExposed.GetHex()) : NullUniValue);
    o.pushKV("total_utxos", k.totalUtxos);
    o.pushKV("total_amount", k.totalAmount);
    o.pushKV("covered_utxos", k.coveredUtxos);
    o.pushKV("covered_amount", k.coveredAmount);
    o.pushKV("covered_by_other_plans", k.coveredByOtherPlans);
    UniValue un(UniValue::VARR);
    for (const lkms::Uncovered& u : k.uncovered) {
        UniValue x(UniValue::VOBJ);
        x.pushKV("outpoint", lkms::OutpointText(u.outpoint));
        x.pushKV("amount", u.amount);
        x.pushKV("reason", u.reason);
        if (u.reason == "excluded") x.pushKV("note", u.note);
        un.push_back(x);
    }
    o.pushKV("uncovered", un);
    o.pushKV("immature_coinbase", Outpoints(k.immatureCoinbase));
    UniValue pending(UniValue::VARR);
    for (const lkms::PendingCoin& p : k.pending) {
        UniValue x(UniValue::VOBJ);
        x.pushKV("outpoint", lkms::OutpointText(p.outpoint));
        x.pushKV("kind", p.kind);
        pending.push_back(x);
    }
    o.pushKV("pending", pending);
    o.pushKV("conflicted", Outpoints(k.conflicted));
    o.pushKV("locked_by_user", Outpoints(k.lockedByUser));
    o.pushKV("watch_only", Outpoints(k.watchOnly));
    o.pushKV("scan_complete", k.scanComplete);
    o.pushKV("unknown_reasons", Strings(k.unknownReasons));
    return o;
}

UniValue SummaryJSON(const lkms::Summary& s)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("legacy_key_count", s.legacyKeyCount);
    o.pushKV("total_utxos", s.totalUtxos);
    o.pushKV("covered_utxos", s.coveredUtxos);
    o.pushKV("uncovered_utxos", s.uncoveredUtxos);
    o.pushKV("exposure_status", s.exposure);
    o.pushKV("coverage_status", s.coverage);
    o.pushKV("coverage_percent", s.coveragePercent);
    o.pushKV("total_batches", s.totalBatches);
    o.pushKV("funded_batches", s.fundedBatches);
    o.pushKV("mature_batches", s.matureBatches);
    o.pushKV("ready_batches", s.readyBatches);
    o.pushKV("group_status", s.hasGroupStatus ? UniValue(s.groupStatus) : NullUniValue);
    o.pushKV("release_ready", s.releaseReady);
    o.pushKV("blocking_reasons", Strings(s.blockingReasons));
    return o;
}

// Compare without key order: the fixture's objects were written by Python.
bool Same(const UniValue& a, const UniValue& b)
{
    if (a.getType() != b.getType()) return false;
    if (a.isObject()) {
        if (a.size() != b.size()) return false;
        for (const std::string& k : a.getKeys())
            if (!Same(find_value(a, k), find_value(b, k))) return false;
        return true;
    }
    if (a.isArray()) {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i)
            if (!Same(a[i], b[i])) return false;
        return true;
    }
    return a.write() == b.write();
}

void CheckSame(const std::string& label, const UniValue& got, const UniValue& want)
{
    BOOST_CHECK_MESSAGE(Same(got, want), label << "\n got: " << got.write() << "\nwant: " << want.write());
}

std::vector<lkms::Coin> Synthetic(size_t count)
{
    std::vector<lkms::Coin> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const std::string tag = "lkms-utxo/" + std::to_string(i);
        unsigned char h[32];
        CSHA256().Write((const unsigned char*)tag.data(), tag.size()).Finalize(h);
        lkms::Coin c;
        c.outpoint = COutPoint(uint256S(HexStr(h, h + 32)), i % 3);
        c.height = 1 + (i * 7919) % 5000;
        c.value = 100000000 + i;
        c.form = i % 5 == 0 ? lkms::Form::UNCOMPRESSED : lkms::Form::COMPRESSED;
        out.push_back(c);
    }
    std::sort(out.begin(), out.end(), lkms::CoinLess);
    return out;
}

// Every coin in exactly one batch, in order; every batch within the limits;
// every batch but the last is full (the next coin did not fit).
void CheckPartition(const std::vector<lkms::Coin>& coins, const lkms::BatchParams& p,
                    const std::vector<lkms::PlannedBatch>& batches)
{
    size_t next = 0;
    for (size_t b = 0; b < batches.size(); ++b) {
        int64_t bytes = 0;
        for (size_t i : batches[b].coins) {
            BOOST_REQUIRE_EQUAL(i, next++);
            bytes += coins[i].form == lkms::Form::UNCOMPRESSED ? p.inputBytesUncompressed : p.inputBytesCompressed;
        }
        const size_t n = batches[b].coins.size();
        BOOST_REQUIRE(n > 0);
        BOOST_REQUIRE_EQUAL(batches[b].weight, lkms::SweepWeight(n, bytes, p));
        BOOST_REQUIRE(batches[b].weight <= p.maxWeight);
        BOOST_REQUIRE(p.releaseCost + (int64_t)n <= p.maxCost);
        BOOST_REQUIRE((int64_t)n * p.inputSigopsCost <= p.maxSigopsCost);
        if (b + 1 < batches.size()) {
            const lkms::Coin& c = coins[next];
            const int64_t more = c.form == lkms::Form::UNCOMPRESSED ? p.inputBytesUncompressed : p.inputBytesCompressed;
            BOOST_REQUIRE(lkms::SweepWeight(n + 1, bytes + more, p) > p.maxWeight || p.releaseCost + (int64_t)n + 1 > p.maxCost ||
                          (int64_t)(n + 1) * p.inputSigopsCost > p.maxSigopsCost);
        }
    }
    BOOST_REQUIRE_EQUAL(next, coins.size());
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(lkms_tests, LkmsSetup)

BOOST_AUTO_TEST_CASE(lkms_fixture_keys)
{
    const UniValue doc = Vectors();
    const UniValue& keys = find_value(doc, "keys");
    BOOST_REQUIRE(keys.size() >= 5);
    for (const std::string& name : keys.getKeys()) {
        const UniValue& k = find_value(keys, name);
        CPubKey c, u;
        SeedKey(find_value(k, "seed").get_str(), c, u);
        BOOST_CHECK_EQUAL(HexStr(c.begin(), c.end()), find_value(k, "key_id").get_str());
        BOOST_CHECK_EQUAL(HexStr(u.begin(), u.end()), find_value(k, "pubkey_uncompressed").get_str());
        const UniValue& addrs = find_value(k, "addresses");
        BOOST_CHECK_EQUAL(CBitcoinAddress(c.GetID()).ToString(), addrs[0].get_str());
        BOOST_CHECK_EQUAL(CBitcoinAddress(u.GetID()).ToString(), addrs[1].get_str());
        // The wallet's own key identity: both forms give the same key_id.
        BOOST_CHECK_EQUAL(lkmswallet::KeyIdOf(u), find_value(k, "key_id").get_str());
        BOOST_CHECK_EQUAL(lkmswallet::KeyIdOf(c), find_value(k, "key_id").get_str());
    }
}

BOOST_AUTO_TEST_CASE(lkms_fixture_cases)
{
    const UniValue doc = Vectors();
    std::map<std::string, std::string> keyIds;
    std::map<std::string, std::vector<std::string> > addresses;
    const UniValue& keys = find_value(doc, "keys");
    for (const std::string& name : keys.getKeys()) {
        keyIds[name] = find_value(find_value(keys, name), "key_id").get_str();
        const UniValue& a = find_value(find_value(keys, name), "addresses");
        addresses[name] = {a[0].get_str(), a[1].get_str()};
    }
    const UniValue& params = find_value(doc, "batch_params");
    const UniValue& cases = find_value(doc, "cases");
    BOOST_REQUIRE(cases.size() >= 30);
    std::set<std::string> statuses, coverages, exposures, reasons;
    for (size_t i = 0; i < cases.size(); ++i) {
        const UniValue& c = cases[i];
        const std::string name = find_value(c, "name").get_str();
        const UniValue& want = find_value(c, "expected");
        const lkms::Input in = CaseInput(c, keyIds, addresses);
        const lkms::Report rep = lkms::Evaluate(in);
        UniValue ks(UniValue::VARR);
        for (const lkms::KeyReport& k : rep.keys) ks.push_back(KeyJSON(k));
        CheckSame(name + " keys", ks, find_value(want, "keys"));
        BOOST_CHECK_MESSAGE(rep.coverage == find_value(want, "coverage_status").get_str(), name);
        BOOST_CHECK_MESSAGE(rep.exposure == find_value(want, "exposure_status").get_str(), name);
        CheckSame(name + " summary", SummaryJSON(rep.summary), find_value(want, "summary"));
        if (in.group.present) {
            UniValue bs(UniValue::VARR);
            for (const lkms::BatchReport& b : rep.batches) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("plan_id", b.planId);
                o.pushKV("chosen_funding", b.hasChosen ? UniValue(lkms::OutpointText(b.chosen)) : NullUniValue);
                o.pushKV("funded", b.funded);
                o.pushKV("mature", b.mature);
                o.pushKV("ready", b.ready);
                o.pushKV("fee", b.hasFee ? UniValue(b.fee) : NullUniValue);
                bs.push_back(o);
            }
            CheckSame(name + " batches", bs, find_value(want, "batches"));
            statuses.insert(rep.summary.groupStatus);
        }
        std::vector<COutPoint> eligible;
        for (const lkms::Coin& e : rep.eligible) eligible.push_back(e.outpoint);
        CheckSame(name + " eligible", Outpoints(eligible), find_value(want, "eligible"));
        if (find_value(c, "batch_params").isStr()) {
            const lkms::BatchParams p = Params(find_value(params, find_value(c, "batch_params").get_str()));
            std::vector<lkms::PlannedBatch> parts;
            std::string error;
            BOOST_REQUIRE_MESSAGE(lkms::PlanBatches(rep.eligible, p, parts, error), error);
            UniValue ps(UniValue::VARR);
            for (const lkms::PlannedBatch& b : parts) {
                UniValue o(UniValue::VOBJ);
                std::vector<COutPoint> ops;
                for (size_t k : b.coins) ops.push_back(rep.eligible[k].outpoint);
                o.pushKV("outpoints", Outpoints(ops));
                o.pushKV("legacy_total", b.legacyTotal);
                o.pushKV("weight", b.weight);
                o.pushKV("vsize", b.vsize);
                o.pushKV("cost", b.cost);
                o.pushKV("est_fee", b.estFee);
                ps.push_back(o);
            }
            CheckSame(name + " partition", ps, find_value(want, "partition"));
            CheckPartition(rep.eligible, p, parts);
        }
        coverages.insert(rep.coverage);
        exposures.insert(rep.exposure);
        for (const std::string& r : rep.summary.blockingReasons) reasons.insert(r);
    }
    // The cases reach every status word.
    BOOST_CHECK_EQUAL(statuses.size(), 9U);
    BOOST_CHECK_EQUAL(coverages.size(), 3U);
    BOOST_CHECK_EQUAL(exposures.size(), 3U);
    BOOST_CHECK(reasons.size() >= 17);

    const UniValue& ids = find_value(doc, "group_ids");
    for (size_t i = 0; i < ids.size(); ++i) {
        std::vector<COutPoint> ops;
        const UniValue& o = find_value(ids[i], "outpoints");
        for (size_t j = 0; j < o.size(); ++j) ops.push_back(Outpoint(o[j].get_str()));
        BOOST_CHECK_EQUAL(lkms::GroupId(ops, RawHash(find_value(ids[i], "migration_root").get_str())),
                          find_value(ids[i], "expected").get_str());
    }
}

// The file's regtest numbers are the node's own: weight limit, verification
// budget, SHRINCS costs and witness sizes, input sizes and sigops.
BOOST_AUTO_TEST_CASE(lkms_params_from_node_functions)
{
    const UniValue doc = Vectors();
    const UniValue& params = find_value(doc, "batch_params");
    for (bool stateful : {false, true}) {
        const lkms::BatchParams want = Params(find_value(params, stateful ? "regtest_stateful" : "regtest_stateless"));
        const lkms::BatchParams got = lkmswallet::DeriveBatchParams(stateful, 8, want.feeRate);
        BOOST_CHECK_EQUAL(got.maxWeight, want.maxWeight);
        BOOST_CHECK_EQUAL(got.maxCost, want.maxCost);
        BOOST_CHECK_EQUAL(got.releaseCost, want.releaseCost);
        BOOST_CHECK_EQUAL(got.releaseWitnessBytes, want.releaseWitnessBytes);
        BOOST_CHECK_EQUAL(got.maxSigopsCost, want.maxSigopsCost);
        BOOST_CHECK_EQUAL(got.inputSigopsCost, want.inputSigopsCost);
        BOOST_CHECK_EQUAL(got.inputBytesCompressed, want.inputBytesCompressed);
        BOOST_CHECK_EQUAL(got.inputBytesUncompressed, want.inputBytesUncompressed);
        BOOST_CHECK_EQUAL(got.dust, want.dust);
        BOOST_CHECK_EQUAL(got.minCommitment, want.minCommitment);
    }
}

// SweepWeight equals GetTransactionWeight of a real-shaped sweep with
// worst-case legacy signatures, also across the input count varint at 253.
BOOST_AUTO_TEST_CASE(lkms_weight_matches_node)
{
    for (bool stateful : {false, true}) {
        const lkms::BatchParams p = lkmswallet::DeriveBatchParams(stateful, 8, 1000000);
        for (size_t n : {1, 2, 100, 251, 252, 253, 254, 600}) {
            for (int uncompressed = 0; uncompressed < 2; ++uncompressed) {
                const CMutableTransaction tx = lkmswallet::WorstCaseSweep(n, uncompressed ? n / 2 : 0, stateful, 8);
                const int64_t bytes = (n - (uncompressed ? n / 2 : 0)) * p.inputBytesCompressed +
                                      (uncompressed ? n / 2 : 0) * p.inputBytesUncompressed;
                BOOST_CHECK_EQUAL(lkms::SweepWeight(n, bytes, p), (int64_t)GetTransactionWeight(CTransaction(tx)));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(lkms_synthetic_partitions)
{
    const UniValue doc = Vectors();
    const UniValue& params = find_value(doc, "batch_params");
    const UniValue& synth = find_value(doc, "synthetic_partitions");
    std::set<int> counts;
    for (size_t i = 0; i < synth.size(); ++i) {
        const int count = find_value(synth[i], "count").get_int();
        counts.insert(count);
        const lkms::BatchParams p = Params(find_value(params, find_value(synth[i], "batch_params").get_str()));
        const std::vector<lkms::Coin> coins = Synthetic(count);
        std::vector<lkms::PlannedBatch> parts;
        std::string error;
        BOOST_REQUIRE_MESSAGE(lkms::PlanBatches(coins, p, parts, error), error);
        CheckPartition(coins, p, parts);
        const UniValue& want = find_value(synth[i], "expected");
        const UniValue& sizes = find_value(want, "batch_sizes");
        BOOST_REQUIRE_EQUAL(parts.size(), sizes.size());
        for (size_t b = 0; b < parts.size(); ++b) BOOST_CHECK_EQUAL((int)parts[b].coins.size(), sizes[b].get_int());
        BOOST_CHECK_EQUAL(parts[0].weight, find_value(want, "first_batch_weight").get_int64());
        BOOST_CHECK_EQUAL(lkms::OutpointText(coins[parts.back().coins[0]].outpoint),
                          find_value(want, "last_batch_first_outpoint").get_str());
        // Deterministic: the same input gives the same batches.
        std::vector<lkms::PlannedBatch> again;
        BOOST_REQUIRE(lkms::PlanBatches(coins, p, again, error));
        BOOST_REQUIRE_EQUAL(again.size(), parts.size());
        for (size_t b = 0; b < parts.size(); ++b) BOOST_CHECK(again[b].coins == parts[b].coins);
    }
    const std::set<int> need = {1, 10, 100, 1000, 5000, 10000, 50000, 100000};
    BOOST_CHECK(std::includes(counts.begin(), counts.end(), need.begin(), need.end()));
}

BOOST_AUTO_TEST_CASE(lkms_planner_limits)
{
    lkms::BatchParams p = lkmswallet::DeriveBatchParams(false, 8, 1000000);
    std::vector<lkms::PlannedBatch> parts;
    std::string error;
    // No coins: no batches.
    BOOST_CHECK(lkms::PlanBatches({}, p, parts, error) && parts.empty());
    // A limit that no single coin fits is an error, not an empty batch.
    std::vector<lkms::Coin> one = Synthetic(1);
    lkms::BatchParams tiny = p;
    tiny.maxWeight = lkms::SweepWeight(0, 0, p);
    BOOST_CHECK(!lkms::PlanBatches(one, tiny, parts, error) && !error.empty() && parts.empty());
    tiny = p;
    tiny.maxCost = p.releaseCost;
    BOOST_CHECK(!lkms::PlanBatches(one, tiny, parts, error));
    // Sigops: a per-input cost splits batches too.
    std::vector<lkms::Coin> coins = Synthetic(50);
    tiny = p;
    tiny.inputSigopsCost = 4;
    tiny.maxSigopsCost = 40;
    BOOST_REQUIRE(lkms::PlanBatches(coins, tiny, parts, error));
    BOOST_CHECK_EQUAL(parts.size(), 5U);
    CheckPartition(coins, tiny, parts);
    // The stateful (smaller) release signature allows more inputs per batch.
    const lkms::BatchParams s = lkmswallet::DeriveBatchParams(true, 8, 1000000);
    coins = Synthetic(5000);
    std::vector<lkms::PlannedBatch> a, b;
    BOOST_REQUIRE(lkms::PlanBatches(coins, p, a, error) && lkms::PlanBatches(coins, s, b, error));
    BOOST_CHECK(b.front().coins.size() > a.front().coins.size());
    // The commitment estimate covers the sweep fee and a relayable refund.
    for (const lkms::PlannedBatch& x : a) {
        BOOST_CHECK(x.estFee >= p.minCommitment);
        BOOST_CHECK(x.estFee >= (p.feeRate * x.vsize + 999) / 1000);
        BOOST_CHECK(x.estFee >= (p.feeRate * lkms::RefundVsize(p) + 999) / 1000 + p.dust);
    }
}

BOOST_AUTO_TEST_CASE(lkms_evaluate_negative)
{
    // A coin that is in two active plans counts once; a coin in an inactive
    // plan is uncovered; an address-only key can never be complete.
    lkms::Input in;
    in.chain.tip = 300;
    in.chain.activationHeight = 130;
    in.chain.commitHeight = 118;
    in.chain.delay = 10;
    in.chain.coinbaseMaturity = 60;
    lkms::Key k;
    k.ref = "02aa";
    in.keys.push_back(k);
    lkms::Coin c;
    c.key = k.ref;
    c.value = 5;
    c.height = 200;
    c.outpoint = COutPoint(uint256S("01"), 0);
    in.coins.push_back(c);
    c.outpoint = COutPoint(uint256S("02"), 0);
    in.coins.push_back(c);
    in.plans.push_back({"a", {in.coins[0].outpoint, in.coins[1].outpoint}, true});
    in.plans.push_back({"b", {in.coins[0].outpoint}, true});
    lkms::Report r = lkms::Evaluate(in);
    BOOST_CHECK_EQUAL(r.keys[0].coveredUtxos, 2);
    BOOST_CHECK_EQUAL(r.keys[0].coveredAmount, 10);
    BOOST_CHECK_EQUAL(r.coverage, "complete");
    in.plans[0].active = false;
    r = lkms::Evaluate(in);
    BOOST_CHECK_EQUAL(r.coverage, "incomplete");
    BOOST_CHECK_EQUAL(r.keys[0].uncovered.size(), 1U);
    BOOST_CHECK_EQUAL(r.summary.coveragePercent, 50);
    in.keys[0].pubkeyKnown = false;
    r = lkms::Evaluate(in);
    BOOST_CHECK_EQUAL(r.coverage, "unknown");
    BOOST_CHECK(r.eligible.empty());
    // Evidence is never cleared by anything in the model.
    in.keys[0].pubkeyKnown = true;
    in.keys[0].evidence.push_back({uint256S("05"), "reorged_out"});
    in.facts.synced = false;
    r = lkms::Evaluate(in);
    BOOST_CHECK_EQUAL(r.exposure, "known_exposed");
}

BOOST_AUTO_TEST_SUITE_END()
