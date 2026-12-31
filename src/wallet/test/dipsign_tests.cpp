// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// Unit tests for the DIP wallet signers. Built with --enable-dip-regtest.

#include "chainparams.h"
#include "dipaddress.h"
#include "dipflags.h"
#include "script/dipverify.h"
#include "script/shrincs.h"
#include "test/test_bitcoin.h"
#include "util.h"
#include "utilstrencodings.h"
#include "wallet/dipsign.h"
#include "wallet/dipwallet.h"

#include <boost/test/unit_test.hpp>

using dipsign::Bytes;

namespace {
const unsigned char SECRET[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                  17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

uint256 Msg(unsigned char b)
{
    uint256 m;
    memset(m.begin(), b, 32);
    return m;
}

void CheckSuite(dipsign::Suite suite, size_t pubSize, size_t sigSize)
{
    Bytes pub, again, sig;
    BOOST_REQUIRE(dipsign::DerivePublicKey(suite, SECRET, pub));
    BOOST_REQUIRE(dipsign::DerivePublicKey(suite, SECRET, again));
    BOOST_CHECK_EQUAL(pub.size(), pubSize);
    BOOST_CHECK(pub == again); // deterministic from the wallet secret
    BOOST_REQUIRE(dipsign::Sign(suite, SECRET, pub, Msg(7), -1, sig));
    BOOST_CHECK_EQUAL(sig.size(), sigSize);
    BOOST_CHECK(dip::Verify(suite, pub.data(), pub.size(), sig.data(), sig.size(), Msg(7)));
    BOOST_CHECK(!dip::Verify(suite, pub.data(), pub.size(), sig.data(), sig.size(), Msg(8)));

    // Another secret gives another key, and signing refuses a foreign key.
    unsigned char other[32];
    memcpy(other, SECRET, 32);
    other[0] ^= 1;
    Bytes otherPub;
    BOOST_REQUIRE(dipsign::DerivePublicKey(suite, other, otherPub));
    BOOST_CHECK(otherPub != pub);
    BOOST_CHECK(!dipsign::Sign(suite, other, pub, Msg(7), -1, sig));
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(dipsign_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p521)
{
    CheckSuite(dipsign::SUITE_P521, 67, 132);
    Bytes pub, sig;
    BOOST_REQUIRE(dipsign::DerivePublicKey(dipsign::SUITE_P521, SECRET, pub));
    BOOST_CHECK(pub[0] == 2 || pub[0] == 3);
    // Low-S: the high half of the order is rejected by the verifier, so every
    // returned signature must verify; check a few independent nonces.
    for (int i = 0; i < 8; ++i) {
        BOOST_REQUIRE(dipsign::Sign(dipsign::SUITE_P521, SECRET, pub, Msg(i), -1, sig));
        BOOST_CHECK(dip::Verify(dipsign::SUITE_P521, pub.data(), pub.size(), sig.data(), sig.size(), Msg(i)));
    }
}

BOOST_AUTO_TEST_CASE(falcon)
{
    CheckSuite(dipsign::SUITE_FALCON, 1793, 1280);
}

BOOST_AUTO_TEST_CASE(shrincs_stateless)
{
    CheckSuite(dipsign::SUITE_SHRINCS, 48, 5777);
}

BOOST_AUTO_TEST_CASE(shrincs_stateful_positions)
{
    Bytes pub, sig;
    BOOST_REQUIRE(dipsign::DerivePublicKey(dipsign::SUITE_SHRINCS, SECRET, pub));
    for (int counter = 0; counter < (int)dipsign::SHRINCS_STATEFUL_CAPACITY; ++counter) {
        BOOST_REQUIRE(dipsign::Sign(dipsign::SUITE_SHRINCS, SECRET, pub, Msg(counter), counter, sig));
        // Position k < 8 signs at depth k+1, position 8 at depth 8.
        const unsigned depth = counter == 8 ? 8 : counter + 1;
        BOOST_CHECK_EQUAL(sig[0], 255 - depth);
        BOOST_CHECK_EQUAL(sig.size(), ShrincsSignatureSize(sig[0]));
        BOOST_CHECK(dip::Verify(dipsign::SUITE_SHRINCS, pub.data(), pub.size(), sig.data(), sig.size(), Msg(counter)));
    }
    BOOST_CHECK(!dipsign::Sign(dipsign::SUITE_SHRINCS, SECRET, pub, Msg(1), dipsign::SHRINCS_STATEFUL_CAPACITY, sig));
}

BOOST_AUTO_TEST_CASE(policy_b_vector)
{
    // DIP-P2MR "Policy B example": P = bytes 00..2f.
    dipwallet::Entry e;
    dipwallet::Clause c;
    c.suite = dipsign::SUITE_SHRINCS;
    for (int i = 0; i < 48; ++i) c.pub.push_back(i);
    e.clauses.push_back(c);
    const Bytes body = e.Body();
    BOOST_CHECK_EQUAL(body.size(), 37U);
    BOOST_CHECK_EQUAL(HexStr(body.begin() + 5, body.end()),
                      "37da5d10f981e8534e79960bd34ff16c60eac9d09c19ba7d52f06947b694acdb");
    const uint256 root = e.Root();
    BOOST_CHECK_EQUAL(HexStr(root.begin(), root.end()),
                      "4dd23efbec5bcbb8bc9edcb7b2d92a0459ccc55ad998284470980dc7216eeeca");
}

BOOST_AUTO_TEST_CASE(network_parameters)
{
    BOOST_CHECK_EQUAL(DipDelay(), 1440);
    BOOST_CHECK_EQUAL(std::string(DipHrp()), "doge");
    BOOST_CHECK(!P2MRScheduled()); // no mainnet height is assigned
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(DipDelay(), 144);
    BOOST_CHECK_EQUAL(std::string(DipHrp()), "tdge");
    BOOST_CHECK(!P2MRScheduled());
    SelectParams(CBaseChainParams::REGTEST);
    BOOST_CHECK_EQUAL(DipDelay(), 10);
    BOOST_CHECK_EQUAL(std::string(DipHrp()), "dcrt");
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_CASE(address_round_trip)
{
    SelectParams(CBaseChainParams::REGTEST);
    ForceSetArg("-p2mrheight", "120");
    uint256 root;
    for (int i = 0; i < 32; ++i) root.begin()[i] = 0xa0 + i;
    const std::string addr = dipwallet::EncodeAddress(root);
    BOOST_CHECK_EQUAL(addr.size(), 64U);
    BOOST_CHECK_EQUAL(addr.substr(0, 6), "dcrt1z");
    CScript a, b;
    BOOST_REQUIRE(dipwallet::DecodeAddress(addr, a));
    BOOST_REQUIRE(DecodeP2MR(addr, b)); // the node's own decoder agrees
    BOOST_CHECK(a == b);
    BOOST_CHECK(a == CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end()));
    std::string upper = addr;
    for (char& ch : upper) ch = toupper(ch);
    BOOST_CHECK(dipwallet::DecodeAddress(upper, a));
    std::string bad = addr;
    bad[10] = bad[10] == 'q' ? 'p' : 'q';
    BOOST_CHECK(!dipwallet::DecodeAddress(bad, a));
    std::string mixed = addr;
    mixed[8] = toupper(mixed[8]);
    if (mixed != addr) BOOST_CHECK(!dipwallet::DecodeAddress(mixed, a));
    ForceSetArg("-p2mrheight", "");
    SelectParams(CBaseChainParams::MAIN);
    BOOST_CHECK(!dipwallet::DecodeAddress(addr, a)); // regtest address on mainnet
    BOOST_CHECK_EQUAL(dipwallet::EncodeAddress(root).substr(0, 6), "doge1z");
}

BOOST_AUTO_TEST_SUITE_END()
