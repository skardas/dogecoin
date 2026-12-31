// Distributed under the MIT software license, see COPYING.
#include "bench.h"
#include "chainparams.h"
#include "coins.h"
#include "script/interpreter.h"
#include "util.h"
#include "validation.h"
#include "dip.h"

// Time only the structural/budget pass. These signatures are placeholders.
static void PSTBPrecheck(benchmark::State& state, unsigned n)
{
    SelectParams(CBaseChainParams::REGTEST);
    ForceSetArg("-p2mrheight", "117");
    ForceSetArg("-pstbcommitheight", "118");
    ForceSetArg("-pstbheight", "130");
    CCoinsView base;
    CCoinsViewCache view(&base);
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = n ? 129 : 0;
    CScript legacy = CScript() << OP_DUP << OP_HASH160 << dip::Bytes(20, 1) << OP_EQUALVERIFY << OP_CHECKSIG;
    CScript script = CScript() << dip::Bytes{0x30,6,2,1,1,2,1,1,0x81} << dip::Bytes(33, 2);
    for (unsigned i = 0; i < n; ++i) {
        uint256 hash;
        WriteLE32(hash.begin(), i + 1);
        auto coins = view.ModifyNewCoins(hash, false);
        coins->nHeight = 100;
        coins->vout.emplace_back(1, legacy);
        tx.vin.emplace_back(COutPoint(hash, 0), script, 0xfffffffeU);
    }
    dip::Bytes pk(48), sig(5777), body(72);
    sig[0] = 255;
    const auto key = dip::pstb::PolicyB(pk);
    std::copy_n("PSTB", 4, body.begin());
    WriteLE32(&body[4], 10);
    std::copy(key.begin(), key.end(), body.begin() + 40);
    const auto root = dip::Leaf(0xd6, body);
    const auto id = uint256S("ff00000000");
    {
        auto coins = view.ModifyNewCoins(id, false);
        coins->nHeight = 120;
        coins->vout.emplace_back(2, CScript() << OP_2 << dip::Bytes(root.begin(), root.end()));
    }
    tx.vin.emplace_back(COutPoint(id, 0), CScript(), n ? 10 : 300);
    tx.vin.back().scriptWitness.stack = {pk, sig, body, {dip::pstb::CONTROL}};
    tx.vout.emplace_back(1, CScript() << OP_2 << dip::Bytes(key.begin(), key.end()));
    const CTransaction candidate(tx);
    while (state.KeepRunning()) {
        int64_t budget = 0;
        if (!dip::Check(candidate, view, 420, budget, false, false) || budget != 750 + n)
            throw std::runtime_error("invalid PSTB benchmark fixture");
    }
    ForceSetArg("-p2mrheight", "");
    ForceSetArg("-pstbcommitheight", "");
    ForceSetArg("-pstbheight", "");
    SelectParams(CBaseChainParams::MAIN);
}

static void PSTBRefund(benchmark::State& s) { PSTBPrecheck(s, 0); }
static void PSTBSweep1000(benchmark::State& s) { PSTBPrecheck(s, 1000); }
BENCHMARK(PSTBRefund);
BENCHMARK(PSTBSweep1000);
