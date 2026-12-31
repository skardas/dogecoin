// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// PSTB network parameter tests. Built with --enable-dip-regtest.

#include "chainparams.h"
#include "dipflags.h"
#include "test/test_bitcoin.h"
#include "util.h"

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

BOOST_AUTO_TEST_SUITE_END()
