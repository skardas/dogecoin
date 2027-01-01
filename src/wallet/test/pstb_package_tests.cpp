// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// DIP-PSTB CPFP: the fee rule, the topology checks and the atomic package
// admission with a real signed sweep on a regtest chain. Built with
// --enable-dip-regtest.

#include "chainparams.h"
#include "coins.h"
#include "consensus/merkle.h"
#include "consensus/validation.h"
#include "dogecoin-fees.h"
#include "dipflags.h"
#include "key.h"
#include "miner.h"
#include "policy/policy.h"
#include "pstbpackage.h"
#include "pow.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "util.h"
#include "validation.h"
#include "wallet/dipsign.h"

#include "dip.h"

#include <boost/test/unit_test.hpp>

namespace {
const CFeeRate RELAY(100000); // 0.001 DOGE/kB, the default minimum relay fee

CMutableTransaction Spend(const uint256& hash, uint32_t n, uint32_t inputs = 1)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    for (uint32_t i = 0; i < inputs; ++i)
        tx.vin.push_back(CTxIn(COutPoint(hash, n + i)));
    tx.vout.push_back(CTxOut(COIN, CScript() << OP_2 << std::vector<unsigned char>(32, 1)));
    return tx;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pstb_package_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(package_fee_rule)
{
    CAmount fee = 0, required = 0;
    // 1,700 + 1,500 vbytes at 0.001 DOGE/kB: 320,000 koinu.
    BOOST_CHECK(CheckPSTBPackageFee(100000, 220000, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK_EQUAL(fee, 320000);
    BOOST_CHECK_EQUAL(required, 320000);
    // One koinu below the threshold.
    BOOST_CHECK(CheckPSTBPackageFee(100000, 219999, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::TOO_LOW);
    BOOST_CHECK_EQUAL(required, 320000);
    // The same rounding as CFeeRate::GetFee: floor, and at least 1 koinu.
    BOOST_CHECK(CheckPSTBPackageFee(0, 320, 1, 2, 0, 0, CFeeRate(106667), CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK_EQUAL(required, 320); // 106667 * 3 / 1000 = 320.001 -> 320
    BOOST_CHECK(CheckPSTBPackageFee(0, 0, 1, 1, 0, 0, CFeeRate(1), CFeeRate(0), fee, required) == PSTBFeeResult::TOO_LOW);
    BOOST_CHECK_EQUAL(required, 1);
    // Soft dust fees of both transactions add to the floor.
    BOOST_CHECK(CheckPSTBPackageFee(0, 320000 + 2 * COIN / 100, 1700, 1500, COIN / 100, COIN / 100, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK_EQUAL(required, 320000 + 2 * COIN / 100);
    BOOST_CHECK(CheckPSTBPackageFee(0, 320000 + 2 * COIN / 100 - 1, 1700, 1500, COIN / 100, COIN / 100, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::TOO_LOW);
    // The dynamic mempool minimum fee wins when it is higher (max, not sum).
    BOOST_CHECK(CheckPSTBPackageFee(0, 1599999, 1700, 1500, 0, 0, RELAY, CFeeRate(500000), fee, required) == PSTBFeeResult::TOO_LOW);
    BOOST_CHECK_EQUAL(required, 1600000);
    BOOST_CHECK(CheckPSTBPackageFee(0, 1600000, 1700, 1500, 0, 0, RELAY, CFeeRate(500000), fee, required) == PSTBFeeResult::OK);
    // A below-floor parent (even a negative modified fee) can be paid for.
    BOOST_CHECK(CheckPSTBPackageFee(0, 320000, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK(CheckPSTBPackageFee(-1, 320000, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    // Money range and overflow: MAX_MONEY each is fine alone, the sum is not.
    BOOST_CHECK(CheckPSTBPackageFee(MAX_MONEY, 0, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK(CheckPSTBPackageFee(MAX_MONEY, 1, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    BOOST_CHECK(CheckPSTBPackageFee(MAX_MONEY + 1, 0, 1700, 1500, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    BOOST_CHECK(CheckPSTBPackageFee(std::numeric_limits<CAmount>::max(), std::numeric_limits<CAmount>::max(), 1, 1, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    BOOST_CHECK(CheckPSTBPackageFee(0, 0, 1, 1, MAX_MONEY + 1, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    BOOST_CHECK(CheckPSTBPackageFee(0, 0, 0, 1, 0, 0, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OUT_OF_RANGE);
    // A huge required fee is capped at MAX_MONEY, never wraps around.
    BOOST_CHECK(CheckPSTBPackageFee(MAX_MONEY, 0, 1, 1, MAX_MONEY, MAX_MONEY, RELAY, CFeeRate(0), fee, required) == PSTBFeeResult::OK);
    BOOST_CHECK_EQUAL(required, MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(package_topology)
{
    const CMutableTransaction parentm = Spend(uint256S("01"), 0, 2);
    const CTransaction parent(parentm);
    CMutableTransaction child = Spend(parent.GetHash(), 0);
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(child)), "");
    // The same transaction twice.
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, parent), "package-duplicate");
    // The child spends another output of the parent, two outputs, or something else too.
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(Spend(parent.GetHash(), 1))), "package-topology");
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(Spend(parent.GetHash(), 0, 2))), "package-topology");
    CMutableTransaction extra = child;
    extra.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(extra)), "package-topology");
    // Unrelated transaction.
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(Spend(uint256S("03"), 0))), "package-topology");
    // Wrong order: the "parent" spends the "child".
    const CTransaction c(child);
    BOOST_CHECK(CheckPSTBPackageTopology(c, parent) != "");
    // The child spends an input of the parent too (same input twice in the package).
    CMutableTransaction both = child;
    both.vin.push_back(parentm.vin[0]);
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(parent, CTransaction(both)), "package-duplicate");
    // The parent spends the same input twice.
    CMutableTransaction dup = parentm;
    dup.vin[1] = dup.vin[0];
    const CTransaction d(dup);
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(d, CTransaction(Spend(d.GetHash(), 0))), "package-duplicate");
    // A cycle is impossible with real hashes, but a parent input that names the child is refused.
    CMutableTransaction cyc = parentm;
    cyc.vin[1].prevout = COutPoint(c.GetHash(), 0);
    BOOST_CHECK_EQUAL(CheckPSTBPackageTopology(CTransaction(cyc), c), "package-topology");
}

BOOST_AUTO_TEST_CASE(package_reasons)
{
    CValidationState s;
    s.DoS(0, false, REJECT_INSUFFICIENTFEE, "insufficient priority");
    BOOST_CHECK(IsFeeFloorReject(s));
    CValidationState r;
    r.DoS(0, false, REJECT_INSUFFICIENTFEE, "rate limited free transaction");
    BOOST_CHECK(IsFeeFloorReject(r));
    CValidationState m;
    m.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met");
    BOOST_CHECK(IsFeeFloorReject(m));
    // Replacement fee failures and a full mempool are not the fee floor.
    CValidationState x;
    x.DoS(0, false, REJECT_INSUFFICIENTFEE, "insufficient fee");
    BOOST_CHECK(!IsFeeFloorReject(x));
    CValidationState f;
    f.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool full");
    BOOST_CHECK(!IsFeeFloorReject(f));
    CValidationState n;
    n.DoS(0, false, REJECT_NONSTANDARD, "insufficient priority");
    BOOST_CHECK(!IsFeeFloorReject(n));
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------
// A real regtest chain: P2MR from 241, commitments from 242, sweeps from 254.

namespace {
struct PSTBHeights {
    PSTBHeights()
    {
        ForceSetArg("-p2mrheight", "241");
        ForceSetArg("-pstbcommitheight", "242");
        ForceSetArg("-pstbheight", "254");
    }
    ~PSTBHeights()
    {
        ForceSetArg("-p2mrheight", "");
        ForceSetArg("-pstbcommitheight", "");
        ForceSetArg("-pstbheight", "");
        // An empty value would read as 0: restore the defaults.
        ForceSetArg("-maxmempool", std::to_string(DEFAULT_MAX_MEMPOOL_SIZE));
        ForceSetArg("-limitancestorsize", std::to_string(DEFAULT_ANCESTOR_SIZE_LIMIT));
        ForceSetArg("-blockprioritysize", std::to_string(DEFAULT_BLOCK_PRIORITY_SIZE));
    }
};

struct PSTBChainSetup : PSTBHeights, TestChain240Setup {
    CKey legacyKey;
    CScript legacyScript;
    unsigned char secret[32];
    dipsign::Bytes P;         // the migration key
    uint256 R;                // its policy B root
    CScript migration;        // 52 20 R
    CTransactionRef sweep;
    CAmount commitmentValue = 100000; // 0.001 DOGE: the sweep fee, below the floor
    CAmount legacyValue = 2 * COIN;

    CBlock Mine(const std::vector<CMutableTransaction>& txns)
    {
        const CChainParams& chainparams = Params();
        const CScript spk = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
        std::unique_ptr<CBlockTemplate> t = BlockAssembler(chainparams).CreateNewBlock(spk, true);
        CBlock& block = t->block;
        block.vtx.resize(1);
        for (const CMutableTransaction& tx : txns)
            block.vtx.push_back(MakeTransactionRef(tx));
        // Rebuild the witness commitment for these transactions.
        CMutableTransaction cb(*block.vtx[0]);
        for (size_t i = 0; i < cb.vout.size(); ++i) {
            const CScript& s = cb.vout[i].scriptPubKey;
            if (s.size() >= 38 && s[0] == OP_RETURN && s[1] == 0x24 && s[2] == 0xaa && s[3] == 0x21 && s[4] == 0xa9 && s[5] == 0xed) {
                cb.vout.erase(cb.vout.begin() + i);
                break;
            }
        }
        cb.vin[0].scriptWitness.SetNull();
        block.vtx[0] = MakeTransactionRef(std::move(cb));
        GenerateCoinbaseCommitment(block, chainActive.Tip(), chainparams.GetConsensus(chainActive.Height() + 1));
        unsigned int extraNonce = 0;
        IncrementExtraNonce(&block, chainActive.Tip(), extraNonce);
        while (!CheckProofOfWork(block.GetPoWHash(), block.nBits, chainparams.GetConsensus(0)))
            ++block.nNonce;
        ProcessNewBlock(chainparams, std::make_shared<const CBlock>(block), true, NULL);
        return block;
    }

    CMutableTransaction SpendCoinbase(size_t index, const std::vector<CTxOut>& outs)
    {
        const CTransaction& cb = coinbaseTxns[index];
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.push_back(CTxIn(COutPoint(cb.GetHash(), 0)));
        tx.vout = outs;
        CAmount rest = cb.vout[0].nValue - COIN;
        for (const CTxOut& o : outs) rest -= o.nValue;
        tx.vout.push_back(CTxOut(rest, cb.vout[0].scriptPubKey));
        const uint256 h = SignatureHash(cb.vout[0].scriptPubKey, tx, 0, SIGHASH_ALL, cb.vout[0].nValue, SIGVERSION_BASE);
        std::vector<unsigned char> sig;
        BOOST_CHECK(coinbaseKey.Sign(h, sig));
        sig.push_back(SIGHASH_ALL);
        tx.vin[0].scriptSig = CScript() << sig;
        return tx;
    }

    PSTBChainSetup()
    {
        legacyKey.MakeNewKey(true);
        legacyScript = GetScriptForDestination(legacyKey.GetPubKey().GetID());
        for (int i = 0; i < 32; ++i) secret[i] = uint8_t(i + 7);
        BOOST_REQUIRE(dipsign::DerivePublicKey(dipsign::SUITE_SHRINCS, secret, P));
        R = dip::pstb::PolicyB(P);
        migration = CScript() << OP_2 << std::vector<unsigned char>(R.begin(), R.end());

        // Block 241: the legacy P2PKH coin.
        const CMutableTransaction fund = SpendCoinbase(0, {CTxOut(legacyValue, legacyScript)});
        Mine({fund});
        BOOST_REQUIRE_EQUAL(chainActive.Height(), 241);
        const COutPoint legacyCoin(fund.GetHash(), 0);

        // The template T0, signed by the legacy key with ALL|ANYONECANPAY.
        CMutableTransaction t0;
        t0.nVersion = 2;
        t0.nLockTime = PSTBHeight() - 1;
        t0.vin.push_back(CTxIn(legacyCoin, CScript(), 0xfffffffe));
        t0.vout.push_back(CTxOut(legacyValue, migration));
        {
            const uint256 h = SignatureHash(legacyScript, t0, 0, 0x81, legacyValue, SIGVERSION_BASE);
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(legacyKey.Sign(h, sig));
            sig.push_back(0x81);
            const CPubKey pub = legacyKey.GetPubKey();
            t0.vin[0].scriptSig = CScript() << sig << std::vector<unsigned char>(pub.begin(), pub.end());
        }
        const uint256 genesis = Params().GetConsensus(0).hashGenesisBlock;
        dip::Buffer record;
        record << genesis << t0.GetHash();
        const uint256 C = dip::Hash256(record, "DogePQ/PSTB/Record");
        dip::Bytes body(C.begin(), C.end());
        body.insert(body.end(), P.begin(), P.end());
        const uint256 root = dip::Leaf(0xd6, body);
        const CScript commitment = CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());

        // Block 242: the commitment (h = 242 >= H_C).
        const CMutableTransaction commit = SpendCoinbase(1, {CTxOut(commitmentValue, commitment)});
        Mine({commit});
        // The sweep is valid from max(H_S, h + N) = 254: mine to 253.
        while (chainActive.Height() < 253)
            Mine({});
        BOOST_REQUIRE(PSTBPhaseAt(chainActive.Height() + 1) == PSTBPhase::MANDATORY);

        // The sweep: T0 plus the commitment; the migration key signs the release.
        CMutableTransaction s = t0;
        s.vin.push_back(CTxIn(COutPoint(commit.GetHash(), 0), CScript(), DipDelay()));
        dip::Buffer release;
        release << genesis << s.GetHash();
        WriteCompactSize(release, s.vin.size());
        release << CTxOut(legacyValue, legacyScript);
        release << CTxOut(commitmentValue, commitment);
        dipsign::Bytes sig;
        BOOST_REQUIRE(dipsign::Sign(dipsign::SUITE_SHRINCS, secret, P, dip::Hash256(release, "DogePQ/PSTB/Release"), -1, sig));
        s.vin.back().scriptWitness.stack = {sig, body, {dip::pstb::CONTROL}};
        sweep = MakeTransactionRef(std::move(s));
        BOOST_REQUIRE(IsPSTBSweepShape(*sweep));
    }

    // A child that spends the sweep output and returns it to the migration key minus `fee`.
    CTransactionRef Child(CAmount fee, bool corrupt = false, uint32_t sequence = 0xfffffffd)
    {
        CMutableTransaction c;
        c.nVersion = 2;
        c.vin.push_back(CTxIn(COutPoint(sweep->GetHash(), 0), CScript(), sequence));
        c.vout.push_back(CTxOut(legacyValue - fee, migration));
        CCoinsView dummy;
        CCoinsViewCache view(&dummy);
        view.ModifyNewCoins(sweep->GetHash(), false)->FromTx(*sweep, MEMPOOL_HEIGHT);
        dip::Bytes body{0, 1, 4, 1, 1};
        const uint256 k = dip::Key(4, P);
        body.insert(body.end(), k.begin(), k.end());
        BOOST_REQUIRE(dip::Leaf(0xd2, body) == R);
        dip::Digests digests;
        const uint256 spend = digests.Spend(CTransaction(c), view, 0, R, nullptr);
        dip::Buffer b;
        b << uint8_t(4) << uint8_t(0) << k << spend;
        dipsign::Bytes sig;
        BOOST_REQUIRE(dipsign::Sign(dipsign::SUITE_SHRINCS, secret, P, dip::Hash256(b, "DogePQ/SegWitSign/v1"), -1, sig));
        if (corrupt) sig[100] ^= 1;
        dip::Bytes item{0};
        item.insert(item.end(), P.begin(), P.end());
        item.insert(item.end(), sig.begin(), sig.end());
        c.vin[0].scriptWitness.stack = {dip::Bytes(), item, body, {0xd3}};
        return MakeTransactionRef(std::move(c));
    }

    CAmount SweepFee() const { return commitmentValue; } // the template pays all legacy coins to the key

    // The threshold child fee for this node's policy: exact package floor.
    CAmount ThresholdChildFee()
    {
        LOCK(cs_main);
        PSTBPackageResult res;
        const bool ok = AcceptPSTBPackage(mempool, sweep, Child(COIN / 10), res, 0, CFeeRate(0), true);
        BOOST_REQUIRE_MESSAGE(ok, res.reason + " " + res.debug);
        const CAmount required = std::max(::minRelayTxFeeRate.GetFee(res.parentSize + res.childSize),
                                          mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000).GetFee(res.parentSize + res.childSize));
        BOOST_CHECK_EQUAL(res.requiredFee, required);
        BOOST_CHECK_EQUAL(res.parentFee, SweepFee());
        return required - SweepFee();
    }

    bool InPool(const CTransactionRef& tx)
    {
        return mempool.exists(tx->GetHash());
    }

    void Clear()
    {
        LOCK(cs_main);
        mempool.clear();
        mempool.check(pcoinsTip);
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pstb_package_chain_tests, PSTBChainSetup)

BOOST_AUTO_TEST_CASE(package_admission)
{
    LOCK(cs_main);
    const CAmount threshold = ThresholdChildFee();
    BOOST_CHECK(threshold > 0);

    // The sweep alone is below the fee floor on every path, for the fee only.
    {
        CValidationState state;
        bool missing = false;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, sweep, true, &missing));
        BOOST_CHECK(IsFeeFloorReject(state));
        BOOST_CHECK(!InPool(sweep));
        CValidationState state2;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state2, sweep, false, &missing));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "insufficient priority");
        std::string reason;
        BOOST_CHECK(PrecheckPSTBPackageParent(mempool, sweep, reason));
        BOOST_CHECK_EQUAL(reason, "");
    }
    // The child alone: its parent is not known.
    {
        CValidationState state;
        bool missing = false;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, Child(threshold), true, &missing));
        BOOST_CHECK(missing);
    }

    // One koinu below the threshold: rejected, nothing added.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold - 1), res));
        BOOST_CHECK_EQUAL(res.reason, "package-fee-too-low");
        BOOST_CHECK_EQUAL(res.packageFee, res.requiredFee - 1);
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // A dry run at the threshold adds nothing.
    {
        PSTBPackageResult res;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, Child(threshold), res, 0, CFeeRate(0), true));
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // Exactly at the threshold: both enter.
    const CTransactionRef child = Child(threshold);
    {
        PSTBPackageResult res;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, child, res));
        BOOST_CHECK_EQUAL(res.reason, "");
        BOOST_CHECK(res.parentAccepted && res.childAccepted);
        BOOST_CHECK_EQUAL(res.packageFee, res.requiredFee);
        BOOST_CHECK(InPool(sweep) && InPool(child));
        BOOST_CHECK_EQUAL(mempool.size(), 2U);
        mempool.check(pcoinsTip);
        // The mempool sees one package: the child has the sweep as ancestor.
        LOCK(mempool.cs);
        auto it = mempool.mapTx.find(child->GetHash());
        BOOST_CHECK_EQUAL(it->GetCountWithAncestors(), 2U);
        BOOST_CHECK_EQUAL(it->GetModFeesWithAncestors(), res.packageFee);
        BOOST_CHECK_EQUAL(it->GetSizeWithAncestors(), res.parentSize + res.childSize);
    }
    // Again: both already known, nothing changes.
    {
        PSTBPackageResult res;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, child, res));
        BOOST_CHECK(res.parentKnown && res.childKnown);
        BOOST_CHECK(!res.parentAccepted && !res.childAccepted);
        BOOST_CHECK_EQUAL(mempool.size(), 2U);
    }
    // Another child of the same sweep conflicts with the one in the mempool
    // (no replacement on this path).
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold + 1000, false, 0xfffffffd), res));
        BOOST_CHECK_EQUAL(res.reason, "package-conflict");
        BOOST_CHECK(res.parentKnown);
        BOOST_CHECK(InPool(child));
        BOOST_CHECK_EQUAL(mempool.size(), 2U);
    }
    // sendrawtransaction semantics are unchanged: the sweep alone is still refused after removal.
    Clear();
    {
        CValidationState state;
        bool missing = false;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, sweep, false, &missing, NULL, false, maxTxFee));
        BOOST_CHECK(!InPool(sweep));
    }
}

BOOST_AUTO_TEST_CASE(package_atomicity)
{
    LOCK(cs_main);
    const CAmount threshold = ThresholdChildFee();

    // The child fails (bad signature): the sweep is not left in the mempool.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold, true), res));
        BOOST_CHECK(res.reason.compare(0, 14, "child-invalid:") == 0);
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // The sweep fails (changed release signature, same txid): a high-fee child never rescues it.
    {
        CMutableTransaction bad(*sweep);
        bad.vin.back().scriptWitness.stack[0][200] ^= 1;
        const CTransactionRef badSweep = MakeTransactionRef(std::move(bad));
        BOOST_CHECK(badSweep->GetHash() == sweep->GetHash());
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, badSweep, Child(COIN), res));
        BOOST_CHECK_EQUAL(res.reason, "parent-invalid:bad-dip-spend");
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // A child with a relative lock it cannot meet in the next block.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold, false, 5), res));
        BOOST_CHECK_MESSAGE(res.reason.compare(0, 14, "child-invalid:") == 0, res.reason);
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // Eviction right after insertion: a tiny mempool trims the package. Neither stays.
    {
        ForceSetArg("-maxmempool", "0");
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold), res));
        BOOST_CHECK_EQUAL(res.reason, "package-mempool-full");
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
        mempool.check(pcoinsTip);
        ForceSetArg("-maxmempool", std::to_string(DEFAULT_MAX_MEMPOOL_SIZE));
    }
    // The eviction raised the dynamic mempool minimum fee above the relay
    // fee: now the same package is too cheap, and a child that pays twice
    // as much gets both in.
    {
        const CFeeRate dynamic = mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
        BOOST_CHECK(dynamic > ::minRelayTxFeeRate);
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold), res));
        BOOST_CHECK_EQUAL(res.reason, "package-fee-too-low");
        BOOST_CHECK_EQUAL(res.requiredFee, dynamic.GetFee(res.parentSize + res.childSize));
        PSTBPackageResult res2;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, Child(2 * threshold + SweepFee()), res2, 0, CFeeRate(0), true));
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    Clear();
    // The package size limit comes before any signature check.
    {
        ForceSetArg("-limitancestorsize", "1");
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold), res));
        BOOST_CHECK_EQUAL(res.reason, "package-too-large");
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
        ForceSetArg("-limitancestorsize", std::to_string(DEFAULT_ANCESTOR_SIZE_LIMIT));
    }
    // Absurd fee for the package as a whole, and a fee rate limit.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold), res, threshold + SweepFee() - 1));
        BOOST_CHECK_EQUAL(res.reason, "max-fee-exceeded");
        PSTBPackageResult res2;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold), res2, 0, CFeeRate(1000)));
        BOOST_CHECK_EQUAL(res2.reason, "max-fee-exceeded");
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    // Wrong topology and a parent that is not a sweep: rejected before any lookup.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, Child(threshold), sweep, res));
        BOOST_CHECK_EQUAL(res.reason, "package-topology");
        const CTransactionRef child = Child(threshold);
        CMutableTransaction grandchild;
        grandchild.nVersion = 2;
        grandchild.vin.push_back(CTxIn(COutPoint(child->GetHash(), 0)));
        grandchild.vout.push_back(CTxOut(COIN, migration));
        PSTBPackageResult res2;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, child, MakeTransactionRef(grandchild), res2));
        BOOST_CHECK_EQUAL(res2.reason, "package-not-pstb-pair");
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(package_parent_known)
{
    LOCK(cs_main);
    const CAmount threshold = ThresholdChildFee();
    // The sweep enters alone with a fee delta (prioritisetransaction).
    mempool.PrioritiseTransaction(sweep->GetHash(), sweep->GetHash().ToString(), 0, COIN);
    {
        CValidationState state;
        bool missing = false;
        BOOST_CHECK(AcceptToMemoryPool(mempool, state, sweep, true, &missing));
        BOOST_CHECK(InPool(sweep));
    }
    // A failing child leaves the known parent in place.
    {
        PSTBPackageResult res;
        BOOST_CHECK(!AcceptPSTBPackage(mempool, sweep, Child(threshold, true), res));
        BOOST_CHECK(res.parentKnown);
        BOOST_CHECK(res.reason.compare(0, 14, "child-invalid:") == 0);
        BOOST_CHECK(InPool(sweep));
        BOOST_CHECK_EQUAL(mempool.size(), 1U);
    }
    // The child is checked alone then: its own floor is enough.
    {
        CValidationState state;
        const CTransactionRef child = Child(::minRelayTxFeeRate.GetFee(6000));
        PSTBPackageResult res;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, child, res));
        BOOST_CHECK(res.parentKnown && !res.parentAccepted && res.childAccepted);
        BOOST_CHECK(InPool(child));
        BOOST_CHECK_EQUAL(mempool.size(), 2U);
        mempool.check(pcoinsTip);
    }
    mempool.ClearPrioritisation(sweep->GetHash());
    Clear();
}

namespace {
struct TemplatePos {
    int sweep = -1, child = -1;
    CAmount fees = 0;
};
TemplatePos Template(const CTransactionRef& sweep, const CTransactionRef& child)
{
    std::unique_ptr<CBlockTemplate> t = BlockAssembler(Params()).CreateNewBlock(CScript() << OP_TRUE, true);
    TemplatePos pos;
    for (size_t i = 0; i < t->block.vtx.size(); ++i) {
        if (t->block.vtx[i]->GetHash() == sweep->GetHash()) pos.sweep = i;
        if (t->block.vtx[i]->GetHash() == child->GetHash()) pos.child = i;
    }
    pos.fees = -t->vTxFees[0];
    return pos;
}
} // namespace

BOOST_AUTO_TEST_CASE(package_mined_and_reorg)
{
    const CAmount threshold = ThresholdChildFee();
    // At the relay floor the package rate is below -blockmintxfee (0.01 DOGE/kB),
    // so the default miner does not select it by fee. Without the priority
    // area neither is in the template; the child never comes without the sweep.
    {
        const CTransactionRef child = Child(threshold);
        {
            LOCK(cs_main);
            PSTBPackageResult res;
            BOOST_REQUIRE(AcceptPSTBPackage(mempool, sweep, child, res));
        }
        ForceSetArg("-blockprioritysize", "0");
        TemplatePos pos = Template(sweep, child);
        BOOST_CHECK(pos.sweep == -1 && pos.child == -1);
        // With the default priority area the miner always takes the
        // highest-priority transaction first (an old rule for every
        // transaction): the sweep alone, and the child is too cheap alone.
        ForceSetArg("-blockprioritysize", std::to_string(DEFAULT_BLOCK_PRIORITY_SIZE));
        pos = Template(sweep, child);
        BOOST_CHECK(pos.sweep > 0 && pos.child == -1);
        BOOST_CHECK_EQUAL(pos.fees, SweepFee());
        Clear();
    }
    // A child that lifts the package to the block minimum fee rate: both are
    // selected by the package (ancestor) fee rate, the sweep first, fees counted once.
    CAmount fee = 0;
    {
        LOCK(cs_main);
        PSTBPackageResult res;
        BOOST_REQUIRE(AcceptPSTBPackage(mempool, sweep, Child(threshold), res, 0, CFeeRate(0), true));
        fee = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE).GetFee(res.parentSize + res.childSize) - SweepFee();
    }
    const CTransactionRef child = Child(fee);
    {
        LOCK(cs_main);
        PSTBPackageResult res;
        BOOST_REQUIRE(AcceptPSTBPackage(mempool, sweep, child, res));
    }
    ForceSetArg("-blockprioritysize", "0");
    TemplatePos pos = Template(sweep, child);
    BOOST_CHECK(pos.sweep > 0 && pos.child == pos.sweep + 1);
    BOOST_CHECK_EQUAL(pos.fees, SweepFee() + fee);
    ForceSetArg("-blockprioritysize", std::to_string(DEFAULT_BLOCK_PRIORITY_SIZE));
    pos = Template(sweep, child);
    BOOST_CHECK(pos.sweep > 0 && pos.child > pos.sweep);
    BOOST_CHECK_EQUAL(pos.fees, SweepFee() + fee);

    // Mine both in one block, sweep first.
    CBlock block = Mine({CMutableTransaction(*sweep), CMutableTransaction(*child)});
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 254);
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
    // Disconnect it: the reorg path re-adds with fLimitFree=false. The sweep
    // has low priority and pays less than the relay fee alone, so it is
    // dropped, and its child with it: never a child without its parent.
    {
        CValidationState state;
        {
            LOCK(cs_main);
            BOOST_CHECK(InvalidateBlock(state, Params(), chainActive.Tip()));
        }
        BOOST_CHECK(ActivateBestChain(state, Params()));
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(chainActive.Height(), 253);
        BOOST_CHECK(!InPool(sweep));
        BOOST_CHECK(!InPool(child));
        mempool.check(pcoinsTip);
        // The package rules admit both again.
        PSTBPackageResult res;
        BOOST_CHECK(AcceptPSTBPackage(mempool, sweep, child, res));
        BOOST_CHECK(InPool(sweep) && InPool(child));
    }
}

BOOST_AUTO_TEST_SUITE_END()
