// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.

// The DIP regtest witness encoding rule: with g_dip_strict_witness set (a
// regtest chain with DIP heights), a witness-flagged transaction whose every
// witness is empty is refused, as in DIP-0360 and DogeGo. Without it the
// base rule applies. Built with --enable-dip-regtest only.

#include "primitives/transaction.h"
#include "streams.h"
#include "test/test_bitcoin.h"
#include "version.h"

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {
// Sets the global for one test and restores it afterwards.
struct StrictWitness {
    const bool saved;
    explicit StrictWitness(bool on) : saved(g_dip_strict_witness) { g_dip_strict_witness = on; }
    ~StrictWitness() { g_dip_strict_witness = saved; }
};

CMutableTransaction TwoInputs()
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.resize(2);
    tx.vin[0].prevout = COutPoint(uint256S("01"), 0);
    tx.vin[1].prevout = COutPoint(uint256S("02"), 1);
    tx.vout.resize(1);
    tx.vout[0].nValue = 100000000;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    tx.nLockTime = 7;
    return tx;
}

// The extended (marker 0x00, flag 0x01) encoding, whatever the witnesses hold.
std::vector<unsigned char> Extended(const CMutableTransaction& tx)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    const unsigned char marker = 0, flag = 1;
    s << tx.nVersion << marker << flag << tx.vin << tx.vout;
    for (const CTxIn& in : tx.vin)
        s << in.scriptWitness.stack;
    s << tx.nLockTime;
    return std::vector<unsigned char>(s.begin(), s.end());
}

std::vector<unsigned char> Legacy(const CMutableTransaction& tx)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
    s << tx;
    return std::vector<unsigned char>(s.begin(), s.end());
}

bool IsSuperfluous(const std::ios_base::failure& e)
{
    return std::string(e.what()).find("Superfluous witness record") != std::string::npos;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(dip_witness_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(dip_strict_witness_default_off)
{
    // Only dipinit::CheckSchedule sets it, on a regtest chain with DIP heights.
    BOOST_CHECK(!g_dip_strict_witness);
}

BOOST_AUTO_TEST_CASE(dip_strict_witness_empty_witnesses)
{
    const CMutableTransaction tx = TwoInputs();
    const std::vector<unsigned char> bytes = Extended(tx);
    {
        StrictWitness strict(true);
        CDataStream s(bytes, SER_NETWORK, PROTOCOL_VERSION);
        CMutableTransaction m;
        BOOST_CHECK_EXCEPTION(s >> m, std::ios_base::failure, IsSuperfluous);
        CDataStream s2(bytes, SER_NETWORK, PROTOCOL_VERSION);
        BOOST_CHECK_EXCEPTION(CTransaction(deserialize, s2), std::ios_base::failure, IsSuperfluous);
    }
    {
        // Base behaviour: the transaction decodes, with no witness, and is
        // the same transaction as its legacy encoding.
        StrictWitness strict(false);
        CDataStream s(bytes, SER_NETWORK, PROTOCOL_VERSION);
        CMutableTransaction m;
        BOOST_CHECK_NO_THROW(s >> m);
        BOOST_CHECK(s.empty());
        BOOST_CHECK(!m.HasWitness());
        BOOST_CHECK(CTransaction(m).GetHash() == CTransaction(tx).GetHash());
        BOOST_CHECK(Legacy(m) == Legacy(tx));
        CDataStream s2(bytes, SER_NETWORK, PROTOCOL_VERSION);
        const CTransaction t(deserialize, s2);
        BOOST_CHECK(!t.HasWitness());
        BOOST_CHECK(t.GetWitnessHash() == t.GetHash());
    }
}

BOOST_AUTO_TEST_CASE(dip_strict_witness_other_encodings)
{
    StrictWitness strict(true);
    // One non-empty witness: accepted, and the encoding round-trips.
    CMutableTransaction tx = TwoInputs();
    tx.vin[1].scriptWitness.stack.push_back(std::vector<unsigned char>(3, 0xab));
    const std::vector<unsigned char> bytes = Extended(tx);
    CDataStream s(bytes, SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction m;
    BOOST_CHECK_NO_THROW(s >> m);
    BOOST_CHECK(m.HasWitness());
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << m;
    BOOST_CHECK(std::vector<unsigned char>(out.begin(), out.end()) == bytes);

    // The legacy encoding is not affected.
    const CMutableTransaction plain = TwoInputs();
    CDataStream s2(Legacy(plain), SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction m2;
    BOOST_CHECK_NO_THROW(s2 >> m2);
    BOOST_CHECK(CTransaction(m2).GetHash() == CTransaction(plain).GetHash());
}

BOOST_AUTO_TEST_SUITE_END()
