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

BOOST_AUTO_TEST_SUITE_END()
