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

BOOST_AUTO_TEST_CASE(pstb_v3_legacy_hash_type)
{
    // v3 accepts only SIGHASH_NONE without ANYONECANPAY (0x02) in a sweep.
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    std::vector<unsigned char> der;
    BOOST_CHECK(key.Sign(uint256S("01"), der));
    for (unsigned char type : {0x81, 0x82, 0x83, 0x03, 0x02, 0x01}) {
        std::vector<unsigned char> sig = der;
        sig.push_back(type);
        CScript script = CScript() << sig << std::vector<unsigned char>(pub.begin(), pub.end());
        std::vector<unsigned char> pk;
        BOOST_CHECK_EQUAL(dip::pstb::LegacyKey(script, pk), type == 0x02);
        if (type == 0x02) BOOST_CHECK(pk == std::vector<unsigned char>(pub.begin(), pub.end()));
    }
}

BOOST_AUTO_TEST_SUITE_END()
