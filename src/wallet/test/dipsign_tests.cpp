// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// Unit tests for the DIP wallet signers. Built with --enable-dip-regtest.

#include "chainparams.h"
#include "coins.h"
#include "crypto/common.h"
#include "script/interpreter.h"
#include "dip.h"
#include "dipaddress.h"
#include "dipflags.h"
#include "script/dipverify.h"
#include "script/shrincs.h"
#include "test/test_bitcoin.h"
#include "util.h"
#include "utilstrencodings.h"
#include "key.h"
#include "wallet/dipseed.h"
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

namespace {
const char ABANDON[] = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

uint256 SeedRoot(const std::string& policy, unsigned purpose, uint32_t index, std::string* anchorHex = nullptr)
{
    std::string norm, error;
    BOOST_REQUIRE(dipseed::NormalizeMnemonic(ABANDON, norm, error));
    unsigned char seed[64];
    BOOST_REQUIRE(dipseed::MnemonicToSeed(norm, "", seed, error));
    CExtKey node;
    dipseed::AccountNode(seed, 0, node);
    dipwallet::Entry e;
    const std::vector<dipsign::Suite> suites =
        policy == "A" ? std::vector<dipsign::Suite>{dipsign::SUITE_P521} :
        policy == "B" ? std::vector<dipsign::Suite>{dipsign::SUITE_SHRINCS} :
        policy == "C" ? std::vector<dipsign::Suite>{dipsign::SUITE_FALCON} :
                        std::vector<dipsign::Suite>{dipsign::SUITE_SHRINCS, dipsign::SUITE_FALCON};
    for (unsigned i = 0; i < suites.size(); ++i) {
        CKey key;
        BOOST_REQUIRE(dipseed::AnchorKey(node, dipseed::PolicyCode(policy), purpose, index, i, key));
        if (anchorHex && i == 0) *anchorHex = HexStr(key.begin(), key.end());
        dipwallet::Clause c;
        c.suite = suites[i];
        BOOST_REQUIRE(dipsign::DerivePublicKey(suites[i], key.begin(), c.pub));
        e.clauses.push_back(c);
    }
    return e.Root();
}
} // namespace

BOOST_AUTO_TEST_CASE(bip39_vectors)
{
    std::string norm, error;
    BOOST_REQUIRE(dipseed::NormalizeMnemonic("  Abandon abandon ABANDON abandon abandon abandon\tabandon abandon abandon abandon abandon about ", norm, error));
    BOOST_CHECK_EQUAL(norm, ABANDON);
    unsigned char seed[64];
    BOOST_REQUIRE(dipseed::MnemonicToSeed(norm, "TREZOR", seed, error));
    BOOST_CHECK_EQUAL(HexStr(seed, seed + 64),
                      "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04");
    BOOST_CHECK(!dipseed::NormalizeMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon", norm, error));
    BOOST_CHECK(error.find("checksum") != std::string::npos);
    BOOST_CHECK(!dipseed::NormalizeMnemonic("abandon abandon abandon", norm, error));
    BOOST_CHECK(!dipseed::NormalizeMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon dogecoin", norm, error));
    BOOST_CHECK(!dipseed::MnemonicToSeed(ABANDON, "p\xc3\xa4ss", seed, error));
    for (int i = 0; i < 4; ++i) {
        const std::string fresh = dipseed::NewMnemonic();
        BOOST_CHECK(dipseed::NormalizeMnemonic(fresh, norm, error));
        BOOST_CHECK_EQUAL(std::count(fresh.begin(), fresh.end(), ' '), 23);
    }
}

// DogePQ seed v1 vectors, shared with DogeGo (wallet/p2mrkeys seed tests).
BOOST_AUTO_TEST_CASE(seed_vectors)
{
    std::string anchor;
    const uint256 a = SeedRoot("A", 0, 0, &anchor);
    BOOST_CHECK_EQUAL(anchor, "8b8b132614e99ee4fe280eff261e676f3ab761b21280f0d256805d524259bff4");
    BOOST_CHECK_EQUAL(HexStr(a.begin(), a.end()), "6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669");
    const struct { const char* policy; unsigned purpose; uint32_t index; const char* root; } vectors[] = {
        {"B", 0, 0, "3f30f79d5ebb1b6cfed5fffe6e75583b96ad7fd37ff355883d69708383e96c41"},
        {"C", 0, 0, "f00fe2adc29d2f471bab82ffe6fd8f947f39323f533c3f08d58ef9b1376c5535"},
        {"D", 0, 0, "8849ffb9a7551832779a6f067619074d79a41d66a2d66c0b705ae3e36688ca01"},
        {"B", 1, 1, "b08da63347a71e396bcfa994de246422d521886b7d6ec1e649791e3e0f8f97a3"},
    };
    for (const auto& v : vectors) {
        const uint256 r = SeedRoot(v.policy, v.purpose, v.index);
        BOOST_CHECK_EQUAL(HexStr(r.begin(), r.end()), v.root);
    }
    BOOST_CHECK(SeedRoot("B", 0, 1) != SeedRoot("B", 0, 0));
    BOOST_CHECK_EQUAL(dipseed::Path(0, "D", "change", 7), "m/44'/3'/0'/5'/3'/1'/7'");
}

BOOST_AUTO_TEST_CASE(shrincs_bip363_index_width)
{
    // BIP-363: the stateful leaf index field is ceil(min(depth, 32) / 8) bytes.
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(255 - 32), 17u + 4 + 514 + 16 * 32);
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(255 - 40), 17u + 4 + 514 + 16 * 40);
    BOOST_CHECK_EQUAL(ShrincsSignatureSize(0), 4615u);
    Bytes sig(4615, 0);
    BOOST_CHECK_EQUAL(dip::Shrincs(sig.data(), sig.size()), 200);
    sig.resize(4619);
    BOOST_CHECK_EQUAL(dip::Shrincs(sig.data(), sig.size()), 0);
}

BOOST_AUTO_TEST_CASE(reserved_leaf_versions)
{
    // c0, c2 and the even versions d4..fe are reserved: valid in a block,
    // not relayed. Other versions are rejected.
    CCoinsView base;
    CCoinsViewCache view(&base);
    const Bytes body{1, 2, 3};
    CMutableTransaction tx;
    tx.vout.emplace_back(1, CScript() << OP_2 << Bytes(32, 1));
    for (unsigned v : {0xc0u, 0xc2u, 0xc4u, 0xd0u, 0xd4u, 0xfeu}) {
        const uint256 root = dip::Leaf(v, body);
        uint256 hash;
        WriteLE32(hash.begin(), v);
        view.ModifyNewCoins(hash, false)->vout.emplace_back(5, CScript() << OP_2 << Bytes(root.begin(), root.end()));
        tx.vin.assign(1, CTxIn(COutPoint(hash, 0)));
        tx.vin[0].scriptWitness.stack = {body, Bytes{static_cast<unsigned char>(v | 1)}};
        const bool reserved = v == 0xc0 || v == 0xc2 || v >= 0xd4;
        int64_t budget = 0;
        BOOST_CHECK_EQUAL(dip::Check(CTransaction(tx), view, 200, budget, false, false), reserved);
        BOOST_CHECK(!dip::Check(CTransaction(tx), view, 200, budget, false, true));
    }
}

BOOST_AUTO_TEST_SUITE_END()
