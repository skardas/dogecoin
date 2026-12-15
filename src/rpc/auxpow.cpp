// Copyright (c) 2009-2014 The Bitcoin Core developers
// Copyright (c) 2011 Vince Durham
// Copyright (c) 2014-2016 Daniel Kraft
// Copyright (c) 2021-2025 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "rpc/mining.h"

#include "base58.h"
#include "chain.h"
#include "chainparams.h"
#include "consensus/consensus.h"
#include "consensus/params.h"
#include "core_io.h"
#include "init.h"
#include "miner.h"
#include "net.h"
#include "rpc/auxcache.h"
#include "rpc/server.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "validationinterface.h"

#include <stdint.h>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <vector>

#include <univalue.h>

bool fUseNamecoinApi;

static CCriticalSection cs_auxpowrpc;
static CAuxBlockCache auxBlockCache;
static std::vector<std::unique_ptr<CBlockTemplate>> vNewBlockTemplate;

void AuxMiningCheck()
{
    if(!g_connman)
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");

    if (g_connman->GetNodeCount(CConnman::CONNECTIONS_ALL) == 0 && !Params().MineBlocksOnDemand())
        throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Dogecoin is not connected!");

    if (IsInitialBlockDownload() && !Params().MineBlocksOnDemand())
        throw JSONRPCError(RPC_CLIENT_IN_INITIAL_DOWNLOAD,
                           "Dogecoin is downloading blocks...");

    /* This should never fail, since the chain is already
       past the point of merge-mining start.  Check nevertheless.  */
    {
        LOCK(cs_main);
        if (Params().GetConsensus(chainActive.Height() + 1).fAllowLegacyBlocks)
            throw std::runtime_error("getauxblock method is not yet available");
    }
}

// The regtest job registry keeps the cost breakdown with each issued template.
struct AuxJob {
    std::unique_ptr<CBlockTemplate> tmpl;
    unsigned int updates;
    int64_t created;
};

// One registry for both RPCs. Empty payout is the wallet job. Never retain
// pointers across tip changes, failed template creation or eviction.
static std::map<uint256, AuxJob> auxJobs;
static std::map<CScript, uint256> latestAuxJob;
static std::deque<uint256> auxOrder;
static const size_t MAX_LEGACY_AUX_JOBS = 64;

static UniValue LegacyAuxCreate(const CScript& payout)
{
    AuxMiningCheck();
    LOCK(cs_auxpowrpc);
    LOCK(cs_main);
    static const CBlockIndex* cachedParent = nullptr;
    static unsigned int extraNonce = 0;
    const CBlockIndex* pindexPrev = chainActive.Tip();
    const auto& params = Params().GetConsensus(pindexPrev->nHeight + 1);
    if (cachedParent != pindexPrev) {
        latestAuxJob.clear();
        auxJobs.clear();
        auxOrder.clear();
        cachedParent = pindexPrev;
    }
    const auto current = latestAuxJob.find(payout);
    auto job = current == latestAuxJob.end() ? auxJobs.end() : auxJobs.find(current->second);
    const int64_t now = GetTime();
    const unsigned int updates = mempool.GetTransactionsUpdated();
    if (job == auxJobs.end() || (updates != job->second.updates && now - job->second.created > 60)) {
        std::shared_ptr<CReserveScript> reserved;
        if (payout.empty()) {
            GetMainSignals().ScriptForMining(reserved);
            if (!reserved || reserved->reserveScript.empty())
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "No mining key available");
        }
        auto tmpl = BlockAssembler(Params()).CreateNewBlock(
            reserved ? reserved->reserveScript : payout, false);
        if (!tmpl) throw JSONRPCError(RPC_OUT_OF_MEMORY, "out of memory");
        IncrementExtraNonce(&tmpl->block, pindexPrev, extraNonce);
        tmpl->block.SetAuxpowFlag(true);
        const uint256 hash = tmpl->block.GetHash();
        // Once a job is released a pool may mine it even after a restart.
        if (reserved) reserved->KeepScript();
        job = auxJobs.emplace(hash, AuxJob{std::move(tmpl), updates, now}).first;
        latestAuxJob[payout] = hash;
        auxOrder.push_back(hash);
        if (auxOrder.size() > MAX_LEGACY_AUX_JOBS) {
            const uint256 oldest = auxOrder.front();
            auxOrder.pop_front();
            for (auto it = latestAuxJob.begin(); it != latestAuxJob.end(); ) {
                if (it->second == oldest) it = latestAuxJob.erase(it);
                else ++it;
            }
            auxJobs.erase(oldest);
        }
    }
    const auto& tmpl = *job->second.tmpl;
    const CBlock* pblock = &tmpl.block;

    arith_uint256 target;
    bool fNegative, fOverflow;
    target.SetCompact(pblock->nBits, &fNegative, &fOverflow);
    if (fNegative || fOverflow || target == 0)
        throw std::runtime_error("invalid difficulty bits in block");

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", pblock->GetHash().GetHex());
    result.pushKV("chainid", pblock->GetChainId());
    result.pushKV("previousblockhash", pblock->hashPrevBlock.GetHex());
    result.pushKV("coinbasevalue", (int64_t)pblock->vtx[0]->vout[0].nValue);
    result.pushKV("bits", strprintf("%08x", pblock->nBits));
    result.pushKV("height", static_cast<int64_t> (pindexPrev->nHeight + 1));
    result.pushKV(fUseNamecoinApi ? "_target" : "target", HexStr(BEGIN(target), END(target)));

    const auto deployment = GetLegacyP2MRState(pindexPrev, params);
    UniValue info(UniValue::VOBJ);
    info.pushKV("status", deployment.status);
    info.pushKV("voting", HasLegacyP2MRVote(*pblock->vtx[0]));
    if (deployment.height != std::numeric_limits<int>::max())
        info.pushKV("activationheight", deployment.height);
    if (deployment.status == "active") {
        int64_t cost = 0;
        UniValue spends(UniValue::VARR);
        if (tmpl.vTxP2MRCost.size() != pblock->vtx.size())
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Incomplete template costs");
        for (size_t i = 1; i < pblock->vtx.size(); ++i) {
            const int64_t units = tmpl.vTxP2MRCost[i];
            if (!units) continue;
            if (units > MAX_P2MR_TX_COST || !AddP2MRCost(cost, units, MAX_P2MR_BLOCK_COST))
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Invalid template cost");
            UniValue spend(UniValue::VOBJ);
            spend.pushKV("txid", pblock->vtx[i]->GetHash().GetHex());
            spend.pushKV("cost", units);
            spends.push_back(spend);
        }
        info.pushKV("spends", spends);
        info.pushKV("cost", cost);
        info.pushKV("txcostlimit", MAX_P2MR_TX_COST);
        info.pushKV("blockcostlimit", MAX_P2MR_BLOCK_COST);
    }
    result.pushKV("legacyp2mr", info);
    return result;
}

static bool LegacyAuxSubmit(const std::string& hashHex, const std::string& auxpowHex)
{
    AuxMiningCheck();
    LOCK(cs_auxpowrpc);

    if (hashHex.size() != 64 || !IsHex(hashHex))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a 32-byte job hash");
    uint256 hash;
    hash.SetHex(hashHex);
    const auto mit = auxJobs.find(hash);
    if (mit == auxJobs.end())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "block hash unknown");
    // Parse into a copy. A rejected proof must not change the cached job.
    CBlock block = mit->second.tmpl->block;
    {
        LOCK(cs_main);
        // A new tip can arrive before the pool asks for a replacement job.
        if (block.hashPrevBlock != chainActive.Tip()->GetBlockHash())
            throw JSONRPCError(RPC_INVALID_PARAMETER, "stale legacy P2MR job");
    }
    if (auxpowHex.size() > 2 * MAX_BLOCK_SERIALIZED_SIZE || !IsHex(auxpowHex))
        throw JSONRPCError(RPC_MISC_ERROR, "Invalid AuxPoW encoding");
    CDataStream ss(ParseHex(auxpowHex), SER_NETWORK, PROTOCOL_VERSION);
    CAuxPow pow;
    try {
        ss >> pow;
    } catch (const std::ios_base::failure&) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Cannot decode legacy AuxPoW proof");
    }
    if (!ss.empty()) throw JSONRPCError(RPC_MISC_ERROR, "Trailing AuxPoW bytes");
    block.SetAuxpow(new CAuxPow(pow));
    if (block.GetHash() != hash)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "AuxPoW job hash mismatch");

    submitblock_StateCatcher sc(block.GetHash());
    RegisterValidationInterface(&sc);
    std::shared_ptr<const CBlock> shared_block
      = std::make_shared<const CBlock>(block);
    bool fAccepted = ProcessNewBlock(Params(), shared_block, true, nullptr);
    UnregisterValidationInterface(&sc);

    {
        // ProcessNewBlock can accept an unconnected side branch. A successful
        // regtest job must have connected under this branch's actual rules.
        LOCK(cs_main);
        const auto it = mapBlockIndex.find(hash);
        return fAccepted && sc.found && sc.state.IsValid() &&
               it != mapBlockIndex.end() && chainActive.Contains(it->second);
    }
}

static UniValue AuxMiningCreateBlock(const CScript& scriptPubKey)
{
    AuxMiningCheck();
    LOCK(cs_auxpowrpc);

    static unsigned int nTransactionsUpdatedLast;
    static const CBlockIndex* pindexPrev = nullptr;
    static uint64_t nStart;
    static unsigned nExtraNonce = 0;

    // Dogecoin: Never mine witness tx
    const bool fMineWitnessTx = false;

    /* Search for cached blocks with given scriptPubKey and assign it to pBlock
     * if we find a match. This allows for creating multiple aux templates with
     * a single dogecoind instance, for example when a pool runs multiple sub-
     * pools with different payout strategies.
     */
    std::shared_ptr<CBlock> pblock;
    CScriptID scriptID (scriptPubKey);
    auxBlockCache.Get(scriptID, pblock);
    {
        LOCK(cs_main);

        // Update block
        if (!pblock || pindexPrev != chainActive.Tip()
            || (mempool.GetTransactionsUpdated() != nTransactionsUpdatedLast
                && GetTime() - nStart > 60))
        {
            if (pindexPrev != chainActive.Tip())
            {
                // Clear caches since they're obsolete now.
                auxBlockCache.Reset();
                vNewBlockTemplate.clear();
                pblock.reset();
            }

            // Create new block with nonce = 0 and extraNonce = 1
            std::unique_ptr<CBlockTemplate> newBlock
                = BlockAssembler(Params()).CreateNewBlock(scriptPubKey, fMineWitnessTx);
            if (!newBlock)
                throw JSONRPCError(RPC_OUT_OF_MEMORY, "out of memory");

            // Update state only when CreateNewBlock succeeded
            nTransactionsUpdatedLast = mempool.GetTransactionsUpdated();
            pindexPrev = chainActive.Tip();
            nStart = GetTime();

            // Finalise it by setting the version and building the merkle root
            IncrementExtraNonce(&newBlock->block, pindexPrev, nExtraNonce);
            newBlock->block.SetAuxpowFlag(true);

            // Save
            pblock = std::make_shared<CBlock>(newBlock->block);
            auxBlockCache.Add(scriptID, pblock);
            vNewBlockTemplate.push_back(std::move(newBlock));
        }
    }

    // At this point, pblock is always initialised:  If we make it here
    // without creating a new block above, it means that, in particular,
    // pindexPrev == chainActive.Tip().  But for that to happen, we must
    // already have created a pblock in a previous call, as pindexPrev is
    // initialised only when pblock is.
    assert(pblock);

    arith_uint256 target;
    bool fNegative, fOverflow;
    target.SetCompact(pblock->nBits, &fNegative, &fOverflow);
    if (fNegative || fOverflow || target == 0)
        throw std::runtime_error("invalid difficulty bits in block");

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", pblock->GetHash().GetHex());
    result.pushKV("chainid", pblock->GetChainId());
    result.pushKV("previousblockhash", pblock->hashPrevBlock.GetHex());
    result.pushKV("coinbasevalue", (int64_t)pblock->vtx[0]->vout[0].nValue);
    result.pushKV("bits", strprintf("%08x", pblock->nBits));
    result.pushKV("height", static_cast<int64_t> (pindexPrev->nHeight + 1));
    result.pushKV(fUseNamecoinApi ? "_target" : "target", HexStr(BEGIN(target), END(target)));

    return result;
}

static UniValue AuxMiningSubmitBlock(const uint256 hash, const CAuxPow auxpow)
{
    AuxMiningCheck();
    LOCK(cs_auxpowrpc);

    std::shared_ptr<CBlock> pblock;
    if (!auxBlockCache.Get(hash, pblock)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "block hash unknown");
    }
    CBlock& block = *pblock;
    block.SetAuxpow(new CAuxPow(auxpow));
    assert(block.GetHash() == hash);

    submitblock_StateCatcher sc(block.GetHash());
    RegisterValidationInterface(&sc);
    std::shared_ptr<const CBlock> shared_block = std::make_shared<const CBlock>(block);
    ProcessNewBlock(Params(), shared_block, true, nullptr);
    UnregisterValidationInterface(&sc);

    return BIP22ValidationResult(sc.state);
}

UniValue createauxblock(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw std::runtime_error(
            "createauxblock <address>\n"
            "\ncreate a new block and return information required to merge-mine it.\n"
            "\nArguments:\n"
            "1. address      (string, required) specify coinbase transaction payout address\n"
            "\nResult:\n"
            "{\n"
            "  \"hash\"               (string) hash of the created block\n"
            "  \"chainid\"            (numeric) chain ID for this block\n"
            "  \"previousblockhash\"  (string) hash of the previous block\n"
            "  \"coinbasevalue\"      (numeric) value of the block's coinbase\n"
            "  \"bits\"               (string) compressed target of the block\n"
            "  \"height\"             (numeric) height of the block\n"
            "  \"legacyp2mr\"        (object) configured regtest only, vote and validation costs\n"
            + (std::string) (
              fUseNamecoinApi
              ? "  \"_target\"            (string) target in reversed byte order\n"
              : "  \"target\"             (string) target in reversed byte order\n"
            )
            + "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createauxblock", "\"address\"")
            + HelpExampleRpc("createauxblock", "\"address\"")
            );

    // Check coinbase payout address
    CBitcoinAddress coinbaseAddress(request.params[0].get_str());

    if (!coinbaseAddress.IsValid())
        throw JSONRPCError(RPC_INVALID_PARAMETER,"Invalid coinbase payout address");

    const CScript scriptPubKey = GetScriptForDestination(coinbaseAddress.Get());
    if (Params().GetConsensus(0).HasLegacyP2MR()) return LegacyAuxCreate(scriptPubKey);
    return AuxMiningCreateBlock(scriptPubKey);
}

UniValue submitauxblock(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error(
            "submitauxblock <hash> <auxpow>\n"
            "\nsubmit a solved auxpow for a previously block created by 'createauxblock'.\n"
            "\nArguments:\n"
            "1. hash      (string, required) hash of the block to submit\n"
            "2. auxpow    (string, required) serialised auxpow found\n"
            "\nResult:\n"
            "xxxxx        (boolean) whether the submitted block was correct\n"
            "\nExamples:\n"
            + HelpExampleCli("submitauxblock", "\"hash\" \"serialised auxpow\"")
            + HelpExampleRpc("submitauxblock", "\"hash\" \"serialised auxpow\"")
            );

    if (Params().GetConsensus(0).HasLegacyP2MR())
        return LegacyAuxSubmit(request.params[0].get_str(), request.params[1].get_str());
    const uint256 hash = ParseHashV(request.params[0], "hash");
    CAuxPow auxpow;
    if (!DecodeAuxPow(auxpow, request.params[1].get_str())) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "AuxPow decode failed");
    }

    UniValue response = AuxMiningSubmitBlock(hash, auxpow);

    return response.isNull();
}

UniValue getauxblock(const JSONRPCRequest& request)
{
  if (request.fHelp
        || (request.params.size() != 0 && request.params.size() != 2))
      throw std::runtime_error(
          "getauxblock (hash auxpow)\n"
          "\nCreate or submit a merge-mined block.\n"
          "\nWithout arguments, create a new block and return information\n"
          "required to merge-mine it.  With arguments, submit a solved\n"
          "auxpow for a previously returned block.\n"
          "\nArguments:\n"
          "1. hash      (string, optional) hash of the block to submit\n"
          "2. auxpow    (string, optional) serialised auxpow found\n"
          "\nResult (without arguments):\n"
          "{\n"
          "  \"hash\"               (string) hash of the created block\n"
          "  \"chainid\"            (numeric) chain ID for this block\n"
          "  \"previousblockhash\"  (string) hash of the previous block\n"
          "  \"coinbasevalue\"      (numeric) value of the block's coinbase\n"
          "  \"bits\"               (string) compressed target of the block\n"
          "  \"height\"             (numeric) height of the block\n"
          "  \"legacyp2mr\"        (object) configured regtest only, vote and validation costs\n"
          + (std::string) (
            fUseNamecoinApi
            ? "  \"_target\"            (string) target in reversed byte order\n"
            : "  \"target\"             (string) target in reversed byte order\n"
          )
          + "}\n"
          "\nResult (with arguments):\n"
          "xxxxx        (boolean) whether the submitted block was correct\n"
          "\nExamples:\n"
          + HelpExampleCli("getauxblock", "")
          + HelpExampleCli("getauxblock", "\"hash\" \"serialised auxpow\"")
          + HelpExampleRpc("getauxblock", "")
          );

  if (Params().GetConsensus(0).HasLegacyP2MR()) {
      if (request.params.size() == 0) return LegacyAuxCreate(CScript());
      return LegacyAuxSubmit(request.params[0].get_str(), request.params[1].get_str());
  }
  AuxMiningCheck();

  std::shared_ptr<CReserveScript> coinbaseScript;
  GetMainSignals().ScriptForMining(coinbaseScript);

  // If the keypool is exhausted, no script is returned at all.  Catch this.
  if (!coinbaseScript)
      throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, "Error: Keypool ran out, please call keypoolrefill first");

  //throw an error if no script was provided
  if (!coinbaseScript->reserveScript.size())
      throw JSONRPCError(RPC_INTERNAL_ERROR, "No coinbase script available (mining requires a wallet)");

  /* Create a new block?  */
  if (request.params.size() == 0)
  {
      return AuxMiningCreateBlock(coinbaseScript->reserveScript);
  }

  /* Submit a block instead. */
  assert(request.params.size() == 2);

  const uint256 hash = ParseHashV(request.params[0], "hash");
  CAuxPow auxpow;
  if (!DecodeAuxPow(auxpow, request.params[1].get_str())) {
      throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "AuxPow decode failed");
  }

  UniValue response = AuxMiningSubmitBlock(hash, auxpow);

  if (response.isNull()) {
      coinbaseScript->KeepScript();
  }

  return response.isNull();
}

static const CRPCCommand commands[] =
{ //  category              name                      actor (function)         okSafeMode
  //  --------------------- ------------------------  -----------------------  ----------
    { "mining",             "getauxblock",            &getauxblock,            true,  {"hash", "auxpow"} },
    { "mining",             "createauxblock",         &createauxblock,         true,  {"address"} },
    { "mining",             "submitauxblock",         &submitauxblock,         true,  {"hash", "auxpow"} },
};

void RegisterAuxPoWRPCCommands(CRPCTable &t)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
