// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// DIP-PSTB CPFP: mempool admission of a sweep and its child, alone (when the
// sweep pays enough) and as one package (when it does not). Real signatures
// on a real regtest chain. Signature checks per run: the sweep has one legacy
// ECDSA signature and one SHRINCS release signature, the child one SHRINCS
// signature; both paths check each of them once. A package below the fee
// floor is rejected before any signature check.

#include "bench.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/validation.h"
#include "fs.h"
#include "key.h"
#include "miner.h"
#include "policy/policy.h"
#include "pstbpackage.h"
#include "pow.h"
#include "random.h"
#include "script/interpreter.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "txdb.h"
#include "txmempool.h"
#include "util.h"
#include "validation.h"
#include "wallet/dipsign.h"

#include "dip.h"

#include <memory>

namespace {
struct Plan {
    CTransactionRef sweep;
    CAmount value;
};

class PackageFixture
{
public:
    fs::path dir;
    CCoinsViewDB* coinsdb = nullptr;
    CKey coinbaseKey;
    std::vector<CTransaction> coinbases;
    unsigned char secret[32];
    dipsign::Bytes P;
    uint256 R;
    CScript migration;
    Plan low, high; // sweep fee 0.001 DOGE (below the floor) and 1 DOGE

    void Mine(const std::vector<CMutableTransaction>& txns)
    {
        const CChainParams& chainparams = Params();
        const CScript spk = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
        std::unique_ptr<CBlockTemplate> t = BlockAssembler(chainparams).CreateNewBlock(spk, true);
        CBlock& block = t->block;
        block.vtx.resize(1);
        for (const CMutableTransaction& tx : txns)
            block.vtx.push_back(MakeTransactionRef(tx));
        CMutableTransaction cb(*block.vtx[0]);
        for (size_t i = 0; i < cb.vout.size(); ++i) {
            const CScript& s = cb.vout[i].scriptPubKey;
            if (s.size() >= 38 && s[0] == OP_RETURN && s[1] == 0x24 && s[2] == 0xaa) {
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
        coinbases.push_back(*block.vtx[0]);
    }

    CMutableTransaction Pay(size_t index, const std::vector<CTxOut>& outs)
    {
        const CTransaction& cb = coinbases[index];
        CMutableTransaction tx;
        tx.vin.push_back(CTxIn(COutPoint(cb.GetHash(), 0)));
        tx.vout = outs;
        CAmount rest = cb.vout[0].nValue - COIN;
        for (const CTxOut& o : outs) rest -= o.nValue;
        tx.vout.push_back(CTxOut(rest, cb.vout[0].scriptPubKey));
        const uint256 h = SignatureHash(cb.vout[0].scriptPubKey, tx, 0, SIGHASH_ALL, cb.vout[0].nValue, SIGVERSION_BASE);
        std::vector<unsigned char> sig;
        coinbaseKey.Sign(h, sig);
        sig.push_back(SIGHASH_ALL);
        tx.vin[0].scriptSig = CScript() << sig;
        return tx;
    }

    // A legacy coin, its template T0 and the commitment of T0.
    struct Pending {
        CKey key;
        CScript legacy, commitment;
        CMutableTransaction t0;
        dip::Bytes body;
        CAmount value, commitValue;
    };

    Pending Prepare(CAmount value, CAmount commitValue)
    {
        Pending p;
        p.key.MakeNewKey(true);
        p.legacy = GetScriptForDestination(p.key.GetPubKey().GetID());
        p.value = value;
        p.commitValue = commitValue;
        return p;
    }

    void Template(Pending& p, const COutPoint& coin)
    {
        p.t0.nVersion = 2;
        p.t0.nLockTime = PSTBHeight() - 1;
        p.t0.vin.push_back(CTxIn(coin, CScript(), 0xfffffffe));
        p.t0.vout.push_back(CTxOut(p.value, migration));
        const uint256 h = SignatureHash(p.legacy, p.t0, 0, 0x81, p.value, SIGVERSION_BASE);
        std::vector<unsigned char> sig;
        p.key.Sign(h, sig);
        sig.push_back(0x81);
        const CPubKey pub = p.key.GetPubKey();
        p.t0.vin[0].scriptSig = CScript() << sig << std::vector<unsigned char>(pub.begin(), pub.end());
        dip::Buffer record;
        record << Params().GetConsensus(0).hashGenesisBlock << p.t0.GetHash();
        const uint256 C = dip::Hash256(record, "DogePQ/PSTB/Record");
        p.body.assign(C.begin(), C.end());
        p.body.insert(p.body.end(), P.begin(), P.end());
        const uint256 root = dip::Leaf(0xd6, p.body);
        p.commitment = CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
    }

    CTransactionRef Sweep(const Pending& p, const COutPoint& commit)
    {
        CMutableTransaction s = p.t0;
        s.vin.push_back(CTxIn(commit, CScript(), DipDelay()));
        dip::Buffer release;
        release << Params().GetConsensus(0).hashGenesisBlock << s.GetHash();
        WriteCompactSize(release, s.vin.size());
        release << CTxOut(p.value, p.legacy);
        release << CTxOut(p.commitValue, p.commitment);
        dipsign::Bytes sig;
        dipsign::Sign(dipsign::SUITE_SHRINCS, secret, P, dip::Hash256(release, "DogePQ/PSTB/Release"), -1, sig);
        s.vin.back().scriptWitness.stack = {sig, p.body, {dip::pstb::CONTROL}};
        return MakeTransactionRef(std::move(s));
    }

    CTransactionRef Child(const CTransactionRef& sweep, CAmount fee)
    {
        CMutableTransaction c;
        c.nVersion = 2;
        c.vin.push_back(CTxIn(COutPoint(sweep->GetHash(), 0), CScript(), 0xfffffffd));
        c.vout.push_back(CTxOut(sweep->vout[0].nValue - fee, migration));
        CCoinsView dummy;
        CCoinsViewCache view(&dummy);
        view.ModifyNewCoins(sweep->GetHash(), false)->FromTx(*sweep, MEMPOOL_HEIGHT);
        dip::Bytes body{0, 1, 4, 1, 1};
        const uint256 k = dip::Key(4, P);
        body.insert(body.end(), k.begin(), k.end());
        dip::Digests digests;
        const uint256 spend = digests.Spend(CTransaction(c), view, 0, R, nullptr);
        dip::Buffer b;
        b << uint8_t(4) << uint8_t(0) << k << spend;
        dipsign::Bytes sig;
        dipsign::Sign(dipsign::SUITE_SHRINCS, secret, P, dip::Hash256(b, "DogePQ/SegWitSign/v1"), -1, sig);
        dip::Bytes item{0};
        item.insert(item.end(), P.begin(), P.end());
        item.insert(item.end(), sig.begin(), sig.end());
        c.vin[0].scriptWitness.stack = {dip::Bytes(), item, body, {0xd3}};
        return MakeTransactionRef(std::move(c));
    }

    PackageFixture()
    {
        InitSignatureCache();
        ForceSetArg("-p2mrheight", "241");
        ForceSetArg("-pstbcommitheight", "242");
        ForceSetArg("-pstbheight", "254");
        SelectParams(CBaseChainParams::REGTEST);
        ClearDatadirCache();
        dir = fs::temp_directory_path() / strprintf("bench_pstb_package_%lu_%i", (unsigned long)GetTime(), (int)GetRand(100000));
        fs::create_directories(dir);
        ForceSetArg("-datadir", dir.string());
        pblocktree = new CBlockTreeDB(1 << 20, true);
        coinsdb = new CCoinsViewDB(1 << 23, true);
        pcoinsTip = new CCoinsViewCache(coinsdb);
        InitBlockIndex(Params());
        CValidationState state;
        ActivateBestChain(state, Params());

        coinbaseKey.MakeNewKey(true);
        for (int i = 0; i < 240; ++i)
            Mine({});
        for (int i = 0; i < 32; ++i) secret[i] = uint8_t(i + 7);
        dipsign::DerivePublicKey(dipsign::SUITE_SHRINCS, secret, P);
        R = dip::pstb::PolicyB(P);
        migration = CScript() << OP_2 << std::vector<unsigned char>(R.begin(), R.end());

        Pending pl = Prepare(2 * COIN, 100000), ph = Prepare(2 * COIN, COIN);
        const CMutableTransaction fund = Pay(0, {CTxOut(pl.value, pl.legacy), CTxOut(ph.value, ph.legacy)});
        Mine({fund}); // 241
        Template(pl, COutPoint(fund.GetHash(), 0));
        Template(ph, COutPoint(fund.GetHash(), 1));
        const CMutableTransaction commit = Pay(1, {CTxOut(pl.commitValue, pl.commitment), CTxOut(ph.commitValue, ph.commitment)});
        Mine({commit}); // 242
        while (chainActive.Height() < 253)
            Mine({});
        low = {Sweep(pl, COutPoint(commit.GetHash(), 0)), pl.commitValue};
        high = {Sweep(ph, COutPoint(commit.GetHash(), 1)), ph.commitValue};
    }

    ~PackageFixture()
    {
        mempool.clear();
        UnloadBlockIndex();
        delete pcoinsTip;
        delete coinsdb;
        delete pblocktree;
        pcoinsTip = nullptr;
        pblocktree = nullptr;
        fs::remove_all(dir);
        ForceSetArg("-p2mrheight", "");
        ForceSetArg("-pstbcommitheight", "");
        ForceSetArg("-pstbheight", "");
        SelectParams(CBaseChainParams::MAIN);
    }
};

// The exact child fee at the package floor (from a dry run).
CAmount Threshold(PackageFixture& f)
{
    LOCK(cs_main);
    PSTBPackageResult res;
    if (!AcceptPSTBPackage(mempool, f.low.sweep, f.Child(f.low.sweep, COIN / 10), res, 0, CFeeRate(0), true))
        throw std::runtime_error("PSTB package bench fixture: " + res.reason);
    return res.requiredFee - res.parentFee;
}
} // namespace

// Two standalone admissions: a sweep that pays 1 DOGE, then its child.
static void PSTBAdmitStandalone(benchmark::State& state)
{
    PackageFixture f;
    const CTransactionRef child = f.Child(f.high.sweep, COIN / 100);
    while (state.KeepRunning()) {
        LOCK(cs_main);
        CValidationState s1, s2;
        bool missing = false;
        if (!AcceptToMemoryPool(mempool, s1, f.high.sweep, true, &missing) ||
            !AcceptToMemoryPool(mempool, s2, child, true, &missing))
            throw std::runtime_error("standalone bench: " + s1.GetRejectReason() + s2.GetRejectReason());
        mempool.clear();
    }
}

// One package admission: a sweep that pays 0.001 DOGE (below the floor) and
// a child exactly at the package floor.
static void PSTBAdmitPackage(benchmark::State& state)
{
    PackageFixture f;
    const CTransactionRef child = f.Child(f.low.sweep, Threshold(f));
    while (state.KeepRunning()) {
        LOCK(cs_main);
        PSTBPackageResult res;
        if (!AcceptPSTBPackage(mempool, f.low.sweep, child, res))
            throw std::runtime_error("package bench: " + res.reason);
        mempool.clear();
    }
}

// Every check of the package, nothing added (what createpstbcpfp runs).
static void PSTBPackageDryRun(benchmark::State& state)
{
    PackageFixture f;
    const CTransactionRef child = f.Child(f.low.sweep, Threshold(f));
    while (state.KeepRunning()) {
        LOCK(cs_main);
        PSTBPackageResult res;
        if (!AcceptPSTBPackage(mempool, f.low.sweep, child, res, 0, CFeeRate(0), true))
            throw std::runtime_error("dry run bench: " + res.reason);
    }
}

// A package one koinu below the floor: rejected before any signature check.
static void PSTBPackageFeeReject(benchmark::State& state)
{
    PackageFixture f;
    const CTransactionRef child = f.Child(f.low.sweep, Threshold(f) - 1);
    while (state.KeepRunning()) {
        LOCK(cs_main);
        PSTBPackageResult res;
        if (AcceptPSTBPackage(mempool, f.low.sweep, child, res) || res.reason != "package-fee-too-low")
            throw std::runtime_error("fee reject bench: " + res.reason);
    }
}

// The same sweep alone, rejected for its fee (what a node without package
// relay does with it).
static void PSTBSweepAloneReject(benchmark::State& state)
{
    PackageFixture f;
    while (state.KeepRunning()) {
        LOCK(cs_main);
        CValidationState s;
        bool missing = false;
        if (AcceptToMemoryPool(mempool, s, f.low.sweep, true, &missing) || !IsFeeFloorReject(s))
            throw std::runtime_error("sweep reject bench: " + s.GetRejectReason());
    }
}

BENCHMARK(PSTBAdmitStandalone);
BENCHMARK(PSTBAdmitPackage);
BENCHMARK(PSTBPackageDryRun);
BENCHMARK(PSTBPackageFeeReject);
BENCHMARK(PSTBSweepAloneReject);
