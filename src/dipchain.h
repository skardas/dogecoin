// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Regtest DIP hooks for validation, mining and the RPC server. This file and
// dipchain.cpp are built only with --enable-dip-regtest. Each function is
// called from one #ifdef ENABLE_DIP_REGTEST line in an existing Core file.
// Outside a regtest with a DIP height every function does nothing.
#ifndef DOGECOIN_DIPCHAIN_H
#define DOGECOIN_DIPCHAIN_H

#include "amount.h"
#include "dipflags.h"

#include <memory>
#include <stdint.h>
#include <string>

class CBlock;
class CBlockIndex;
class CBlockTemplate;
class CChainParams;
class CCoinsViewCache;
class CMutableTransaction;
class CReserveScript;
class CScript;
class CTransaction;
class CValidationState;
class UniValue;
namespace Consensus { struct Params; }

namespace dipchain {

// IsWitnessEnabled: witness rules start at the P2MR height.
bool WitnessEnabled(const CBlockIndex* pindexPrev);

// AcceptToMemoryPool. Each returns false after setting state.
bool MempoolPremature(const CTransaction& tx, bool witnessEnabled, CValidationState& state);
bool MempoolFrame(const CTransaction& tx, const CCoinsViewCache& view, bool witnessEnabled, CValidationState& state);
bool MempoolVerify(const CTransaction& tx, const CCoinsViewCache& view, bool witnessEnabled,
                   unsigned int& scriptVerifyFlags, CValidationState& state);

// ConnectBlock: P2MR flags, BIP68, and the budget pre-pass over the whole
// block before any script check is queued. Then one check per transaction.
bool ConnectBlockPrepass(const CBlock& block, CValidationState& state, CCoinsViewCache& view,
                         const CBlockIndex* pindex, const CChainParams& chainparams,
                         unsigned int& flags, int& nLockTimeFlags);
bool ConnectBlockTx(const CTransaction& tx, const CCoinsViewCache& view, int height,
                    unsigned int flags, CValidationState& state);

// UpdateTip: drop mempool entries that the new height makes invalid.
void UpdateTipMempool(const CBlockIndex* pindexNew, int oldHeight);

// GenerateCoinbaseCommitment, ContextualCheckBlock and getblocktemplate:
// with a P2MR height the witness commitment follows IsWitnessEnabled.
bool UseWitnessCommitment(const CBlockIndex* pindexPrev, const Consensus::Params& params, bool base);

// BlockAssembler::CreateNewBlock.
void CheckTemplatePayout(const CBlockIndex* pindexPrev, const Consensus::Params& params, const CScript& scriptPubKey);
void DipTrimTemplate(CBlock& block, CBlockTemplate& tmpl, int height, CAmount& fees, uint64_t& weight,
                     uint64_t& size, bool sizeAccounting, uint64_t& txCount);

// Mining RPCs: a P2MR payout address, when P2MR is scheduled.
bool P2MRPayout(const std::string& address, std::shared_ptr<CReserveScript>& script);

// getblockchaininfo softforks entries.
void PushSoftforks(UniValue& softforks, const CBlockIndex* tip);

// createrawtransaction: adds the output for a P2MR recipient. Returns false if
// name is not a P2MR address. Throws before activation or on a duplicate.
bool RawP2MROutput(const std::string& name, const UniValue& amount, CMutableTransaction& tx);
}

#endif // DOGECOIN_DIPCHAIN_H
