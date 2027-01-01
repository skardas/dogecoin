// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// PSTB network parameter tests. Built with --enable-dip-regtest.

#include "chainparams.h"
#include "coins.h"
#include "dipflags.h"
#include "key.h"
#include "script/interpreter.h"
#include "test/test_bitcoin.h"
#include "util.h"
#include "validation.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"
#include "wallet/pstbwallet.h"

#include "dip.h"

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(dippstb_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(pstb_parameters)
{
    // N and the refund delay 30 N per network; no PSTB heights outside regtest.
    BOOST_CHECK_EQUAL(RefundDelay(), 30U * 1440);
    BOOST_CHECK_EQUAL(PSTBHeight(), 0);
    BOOST_CHECK_EQUAL(PSTBCommitHeight(), 0);
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(RefundDelay(), 30U * 144);
    BOOST_CHECK_EQUAL(PSTBHeight(), 0);
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(RefundDelay(), 300U);
    ForceSetArg("-pstbcommitheight", "118");
    ForceSetArg("-pstbheight", "130");
    BOOST_CHECK_EQUAL(PSTBCommitHeight(), 118);
    BOOST_CHECK_EQUAL(PSTBHeight(), 130);
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(PSTBHeight(), 0); // the options are ignored outside regtest
    ForceSetArg("-pstbcommitheight", "");
    ForceSetArg("-pstbheight", "");
}

BOOST_AUTO_TEST_CASE(pstb_legacy_hash_type)
{
    // A sweep accepts only ALL|ANYONECANPAY (0x81) in a sweep.
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    std::vector<unsigned char> der;
    BOOST_CHECK(key.Sign(uint256S("01"), der));
    for (unsigned char type : {0x81, 0x82, 0x83, 0x03, 0x02, 0x01}) {
        std::vector<unsigned char> sig = der;
        sig.push_back(type);
        CScript script = CScript() << sig << std::vector<unsigned char>(pub.begin(), pub.end());
        BOOST_CHECK_EQUAL(dip::pstb::LegacyKey(script), type == 0x81);
    }
}


// Structural pass only (no signature checks): the commitment witness is
// [signature, body, d7] with body = C || P, and the sweep pays PolicyB(P).
namespace {
struct Fixture {
    CCoinsView base;
    CCoinsViewCache view{&base};
    CMutableTransaction tx;
    dip::Bytes pk = dip::Bytes(48, 7), sig = dip::Bytes(5777), body = dip::Bytes(dip::pstb::BODY_SIZE);
    uint256 key;
    Fixture(unsigned n)
    {
        sig[0] = 255;
        key = dip::pstb::PolicyB(pk);
        std::copy(pk.begin(), pk.end(), body.begin() + 32);
        tx.nVersion = 2;
        tx.nLockTime = n ? 129 : 0;
        CScript legacy = CScript() << OP_DUP << OP_HASH160 << dip::Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
        CScript script = CScript() << dip::Bytes{0x30,6,2,1,1,2,1,1,0x81} << dip::Bytes(33, 2);
        for (unsigned i = 0; i < n; ++i) {
            uint256 hash;
            WriteLE32(hash.begin(), i + 1);
            auto coins = view.ModifyNewCoins(hash, false);
            coins->nHeight = 100;
            coins->vout.emplace_back(5, legacy);
            tx.vin.emplace_back(COutPoint(hash, 0), script, 0xfffffffeU);
        }
        const uint256 root = dip::Leaf(0xd6, body);
        const uint256 id = uint256S("ff00000000");
        auto coins = view.ModifyNewCoins(id, false);
        coins->nHeight = 120;
        coins->vout.emplace_back(2, CScript() << OP_2 << dip::Bytes(root.begin(), root.end()));
        tx.vin.emplace_back(COutPoint(id, 0), CScript(), n ? 10 : 300);
        tx.vin.back().scriptWitness.stack = {sig, body, {dip::pstb::CONTROL}};
        tx.vout.emplace_back(1, CScript() << OP_2 << dip::Bytes(key.begin(), key.end()));
    }
    bool Ok()
    {
        int64_t budget = 0;
        return dip::Check(CTransaction(tx), view, 420, budget, false, false);
    }
};
}

BOOST_AUTO_TEST_CASE(pstb_body_c_p)
{
    SelectParams(CBaseChainParams::REGTEST);
    ForceSetArg("-p2mrheight", "117");
    ForceSetArg("-pstbcommitheight", "118");
    ForceSetArg("-pstbheight", "130");
    for (unsigned n : {2u, 0u}) {
        BOOST_CHECK(Fixture(n).Ok());
        {   // the old four-item witness [P, sig, body, d7]
            Fixture f(n);
            f.tx.vin.back().scriptWitness.stack.insert(f.tx.vin.back().scriptWitness.stack.begin(), f.pk);
            BOOST_CHECK(!f.Ok());
        }
        {   // the old 72-byte body
            Fixture f(n);
            f.tx.vin.back().scriptWitness.stack[1].resize(72);
            BOOST_CHECK(!f.Ok());
        }
        {   // an annex
            Fixture f(n);
            f.tx.vin.back().scriptWitness.stack.push_back({0x50});
            BOOST_CHECK(!f.Ok());
        }
        {   // the output pays another key
            Fixture f(n);
            const uint256 other = dip::pstb::PolicyB(dip::Bytes(48, 8));
            f.tx.vout[0].scriptPubKey = CScript() << OP_2 << dip::Bytes(other.begin(), other.end());
            BOOST_CHECK(!f.Ok());
        }
        {   // a second output
            Fixture f(n);
            f.tx.vout.push_back(f.tx.vout[0]);
            BOOST_CHECK(!f.Ok());
        }
    }
    {   // a refund may now use any locktime: the migration key signs it
        Fixture f(0);
        f.tx.nLockTime = 500;
        BOOST_CHECK(f.Ok());
    }
    {   // the sweep still needs locktime H_S - 1
        Fixture f(2);
        f.tx.nLockTime = 0;
        BOOST_CHECK(!f.Ok());
    }
    ForceSetArg("-p2mrheight", "");
    ForceSetArg("-pstbcommitheight", "");
    ForceSetArg("-pstbheight", "");
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(p2pkh_witness_rejected)
{
    // After P2MR a P2PKH input must have an empty witness.
    SelectParams(CBaseChainParams::REGTEST);
    ForceSetArg("-p2mrheight", "117");
    ForceSetArg("-pstbcommitheight", "900");
    ForceSetArg("-pstbheight", "1000");
    CCoinsView base;
    CCoinsViewCache view(&base);
    uint256 hash;
    WriteLE32(hash.begin(), 1);
    view.ModifyNewCoins(hash, false)->vout.emplace_back(5, CScript() << OP_DUP << OP_HASH160 << dip::Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(hash, 0));
    tx.vout.emplace_back(1, CScript() << OP_2 << dip::Bytes(32, 1));
    int64_t budget = 0;
    BOOST_CHECK(dip::Check(CTransaction(tx), view, 420, budget, false, false));
    tx.vin[0].scriptWitness.stack = {dip::Bytes{'P', 'M', 'K', 'B', 0}};
    BOOST_CHECK(!dip::Check(CTransaction(tx), view, 420, budget, false, false));
    ForceSetArg("-p2mrheight", "");
    ForceSetArg("-pstbcommitheight", "");
    ForceSetArg("-pstbheight", "");
    SelectParams(CBaseChainParams::MAIN);
}

// Wallet helpers for several commitments of one plan and one migration key.
BOOST_AUTO_TEST_CASE(pstb_wallet_funding_heights)
{
    using dipwallet::PSTBFundingState;
    // Regtest: H_C 118, H_S 130, N 10, refund 300.
    BOOST_CHECK_EQUAL(dipwallet::PSTBReleaseHeight(120, 130, 10), 130);
    BOOST_CHECK_EQUAL(dipwallet::PSTBReleaseHeight(123, 130, 10), 133);
    BOOST_CHECK_EQUAL(dipwallet::PSTBRefundHeight(123, 300), 423);
    bool rel, ref;
    BOOST_CHECK(dipwallet::PSTBUnspentState(120, 129, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::WAITING && !rel && !ref);
    BOOST_CHECK(dipwallet::PSTBUnspentState(120, 130, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::READY && rel && !ref);
    BOOST_CHECK(dipwallet::PSTBUnspentState(123, 132, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::WAITING && !rel);
    BOOST_CHECK(dipwallet::PSTBUnspentState(123, 133, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::READY && rel);
    // The coins moved (another commitment or plan swept them): refund only.
    BOOST_CHECK(dipwallet::PSTBUnspentState(120, 419, 118, 130, 10, 300, false, rel, ref) == PSTBFundingState::REFUND_WAITING && !rel && !ref);
    BOOST_CHECK(dipwallet::PSTBUnspentState(120, 420, 118, 130, 10, 300, false, rel, ref) == PSTBFundingState::REFUNDABLE && !rel && ref);
    // Still sweepable and old enough for a refund: both are possible.
    BOOST_CHECK(dipwallet::PSTBUnspentState(120, 420, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::READY && rel && ref);
    // Confirmed before H_C: never a PSTB commitment.
    BOOST_CHECK(dipwallet::PSTBUnspentState(117, 500, 118, 130, 10, 300, true, rel, ref) == PSTBFundingState::UNUSABLE && !rel && !ref);
}

BOOST_AUTO_TEST_CASE(pstb_wallet_choose_funding)
{
    using dipwallet::PSTBFunding;
    using dipwallet::PSTBFundingState;
    auto make = [](uint32_t n, int height, PSTBFundingState state, bool rel, bool ref) {
        PSTBFunding f;
        f.outpoint = COutPoint(uint256S("aa"), n);
        f.height = height;
        f.state = state;
        f.canRelease = rel;
        f.canRefund = ref;
        return f;
    };
    COutPoint p;
    std::vector<PSTBFunding> none;
    BOOST_CHECK(!dipwallet::ChooseReleaseFunding(none, p) && !dipwallet::ChooseRefundFunding(none, p));
    // The oldest ready commitment wins; a waiting older one is skipped for it.
    std::vector<PSTBFunding> list{make(0, 120, PSTBFundingState::SWEEP_PENDING, false, false),
                                  make(1, 121, PSTBFundingState::WAITING, false, false),
                                  make(2, 122, PSTBFundingState::READY, true, false),
                                  make(3, 123, PSTBFundingState::READY, true, false),
                                  make(4, 0, PSTBFundingState::UNCONFIRMED, false, false)};
    BOOST_CHECK(dipwallet::ChooseReleaseFunding(list, p) && p.n == 2);
    list[2].state = list[3].state = PSTBFundingState::WAITING;
    list[2].canRelease = list[3].canRelease = false;
    BOOST_CHECK(dipwallet::ChooseReleaseFunding(list, p) && p.n == 1);
    // Refund: the oldest refundable one, else the oldest unspent one.
    BOOST_CHECK(dipwallet::ChooseRefundFunding(list, p) && p.n == 1);
    list[3].canRefund = true;
    BOOST_CHECK(dipwallet::ChooseRefundFunding(list, p) && p.n == 3);
    // Pending, spent and unconfirmed commitments are never chosen.
    std::vector<PSTBFunding> used{make(0, 120, PSTBFundingState::SWEPT, false, false),
                                  make(1, 121, PSTBFundingState::REFUND_PENDING, false, false),
                                  make(2, 0, PSTBFundingState::UNCONFIRMED, false, false)};
    BOOST_CHECK(!dipwallet::ChooseReleaseFunding(used, p) && !dipwallet::ChooseRefundFunding(used, p));
}

BOOST_AUTO_TEST_CASE(pstb_wallet_sweep_of_plan)
{
    // Two plans with the same coins and the same migration key (another
    // output value) have another C. A sweep belongs to the plan named in its body.
    dipwallet::PSTBPlanInfo a, b;
    a.id = uint256S("01");
    b.id = uint256S("02");
    a.migrationRoot = b.migrationRoot = uint256S("33");
    a.inputs = b.inputs = {COutPoint(uint256S("10"), 0), COutPoint(uint256S("11"), 1)};
    CMutableTransaction tx;
    tx.nVersion = 2;
    for (const COutPoint& p : a.inputs) tx.vin.emplace_back(p, CScript(), 0xfffffffe);
    tx.vin.emplace_back(COutPoint(uint256S("20"), 0), CScript(), 10);
    tx.vout.emplace_back(12 * COIN, CScript() << OP_2 << dip::Bytes(a.migrationRoot.begin(), a.migrationRoot.end()));
    dip::Bytes body(80, 0);
    std::copy(a.id.begin(), a.id.end(), body.begin());
    tx.vin.back().scriptWitness.stack = {dip::Bytes(5777), body, {0xd7}};
    BOOST_CHECK(dipwallet::IsPSTBSweepOf(a, CTransaction(tx)));
    BOOST_CHECK(!dipwallet::IsPSTBSweepOf(b, CTransaction(tx)));
    CMutableTransaction other = tx; // another order
    std::swap(other.vin[0], other.vin[1]);
    BOOST_CHECK(!dipwallet::IsPSTBSweepOf(a, CTransaction(other)));
    other = tx; // a refund-like spend: no legacy inputs
    other.vin.erase(other.vin.begin(), other.vin.begin() + 2);
    BOOST_CHECK(!dipwallet::IsPSTBSweepOf(a, CTransaction(other)));
    other = tx; // another key
    other.vout[0].scriptPubKey = CScript() << OP_2 << dip::Bytes(32, 0x44);
    BOOST_CHECK(!dipwallet::IsPSTBSweepOf(a, CTransaction(other)));
    other = tx; // no witness
    other.vin.back().scriptWitness.SetNull();
    BOOST_CHECK(!dipwallet::IsPSTBSweepOf(a, CTransaction(other)));
}

BOOST_AUTO_TEST_CASE(pstb_wallet_migration_key_checks)
{
    dipwallet::Entry e;
    e.policy = "B";
    dipwallet::Clause c;
    c.suite = dipsign::SUITE_SHRINCS;
    c.pub = dip::Bytes(48, 1);
    e.clauses = {c};
    BOOST_CHECK_EQUAL(dipwallet::CheckMigrationEntry(e, -1), "");
    BOOST_CHECK_EQUAL(dipwallet::CheckMigrationEntry(e, 0), "");
    BOOST_CHECK(dipwallet::CheckMigrationEntry(e, 1).find("this key is stateless") != std::string::npos);
    e.stateful = true;
    BOOST_CHECK_EQUAL(dipwallet::StatefulRemaining(e), 9);
    BOOST_CHECK_EQUAL(dipwallet::CheckMigrationEntry(e, -1), "");
    BOOST_CHECK_EQUAL(dipwallet::CheckMigrationEntry(e, 1), "");
    BOOST_CHECK(dipwallet::CheckMigrationEntry(e, 0).find("this key is stateful") != std::string::npos);
    e.nextCounter = 8;
    BOOST_CHECK_EQUAL(dipwallet::StatefulRemaining(e), 1);
    BOOST_CHECK_EQUAL(dipwallet::CheckMigrationEntry(e, -1), "");
    e.nextCounter = 9;
    BOOST_CHECK_EQUAL(dipwallet::StatefulRemaining(e), 0);
    BOOST_CHECK(dipwallet::CheckMigrationEntry(e, -1).find("no stateful signatures left") != std::string::npos);
    e.nextCounter = 20; // never below zero
    BOOST_CHECK_EQUAL(dipwallet::StatefulRemaining(e), 0);
    // Only policy B with one SHRINCS key.
    for (const char* policy : {"A", "C", "D"}) {
        dipwallet::Entry other = e;
        other.policy = policy;
        other.stateful = false;
        BOOST_CHECK(dipwallet::CheckMigrationEntry(other, -1).find("policy B") != std::string::npos);
    }
    dipwallet::Entry two = e;
    two.clauses.push_back(c);
    BOOST_CHECK(dipwallet::CheckMigrationEntry(two, -1).find("policy B") != std::string::npos);
    dipwallet::Entry falcon = e;
    falcon.clauses[0].suite = dipsign::SUITE_FALCON;
    BOOST_CHECK(dipwallet::CheckMigrationEntry(falcon, -1).find("policy B") != std::string::npos);
    dipwallet::Entry shortKey = e;
    shortKey.clauses[0].pub.resize(47);
    BOOST_CHECK(dipwallet::CheckMigrationEntry(shortKey, -1).find("policy B") != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
