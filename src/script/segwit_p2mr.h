// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_SCRIPT_SEGWIT_P2MR_H
#define DOGECOIN_SCRIPT_SEGWIT_P2MR_H

#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script_error.h"
#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

static const unsigned char SEGWIT_P2MR_SUITE_MUSIG = 0x01;
static const unsigned char SEGWIT_P2MR_SUITE_MLDSA = 0x02;
static const unsigned char SEGWIT_P2MR_SUITE_SLHDSA = 0x03;
static const unsigned char SEGWIT_P2MR_SUITE_SHRINCS = 0x04;

static const unsigned char SEGWIT_P2MR_LEAF_VERSION = 0xd2;
static const unsigned char SEGWIT_P2MR_TAPSCRIPT_LEAF_VERSION = 0xc0;

static const unsigned char SEGWIT_P2MR_FLAG_CLTV = 0x01;
static const unsigned char SEGWIT_P2MR_FLAG_CSV = 0x02;

static const int64_t SEGWIT_P2MR_COST_MUSIG = 50;
static const int64_t SEGWIT_P2MR_COST_MLDSA = 100;
static const int64_t SEGWIT_P2MR_COST_SLHDSA = 800;
static const int64_t SEGWIT_P2MR_COST_SHRINCS_STATEFUL = 200;
static const int64_t SEGWIT_P2MR_COST_SHRINCS_STATELESS = 750;
static const int64_t SEGWIT_P2MR_COST_RESERVED = 1000;

/** Tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data). */
uint256 SegWitP2MRTaggedHash(const std::string& tag, const std::vector<unsigned char>& data);

/** Key commitment: T("DogePQ/SegWitKey/v1", suite || CompactSize(pk.size()) || pk). */
uint256 SegWitP2MRKeyCommitment(unsigned char suite, const std::vector<unsigned char>& pk);

/** Leaf hash: T("TapLeaf", leaf_version || CompactSize(leaf_body.size()) || leaf_body). */
uint256 SegWitP2MRLeafHash(unsigned char leaf_version, const std::vector<unsigned char>& leaf_body);

/** Branch hash: T("TapBranch", min(a, b) || max(a, b)). */
uint256 SegWitP2MRBranchHash(const uint256& a, const uint256& b);

/** True if this build can verify the given enforced suite. */
bool SegWitP2MRSuiteAvailable(unsigned char suite);

/** Startup self-test for M, D, H, S backends (valid + wrong-msg + wrong-ctx). */
bool CheckSegWitP2MRBackends();

/** Low-level cryptographic signature verification for suites 0x01..0x04. */
bool SegWitP2MRVerifySignature(unsigned char suite, const std::vector<unsigned char>& pubkey,
                               const std::vector<unsigned char>& sig, const uint256& msg);

/** Compute BIP 341-style spend digest D_spend = T("DogePQ/SegWitSpend/v1", sig_msg || root). */
bool ComputeSegWitP2MRSpendDigest(const CTransaction& tx, unsigned int nIn,
                                  const std::vector<CTxOut>& spentOutputs,
                                  const uint256& genesisHash,
                                  unsigned char hashType,
                                  const std::vector<unsigned char>* annex,
                                  const uint256& leafHash,
                                  const uint256& root,
                                  uint256& spendDigestOut,
                                  const PrecomputedTransactionData* cache = nullptr);

/** Compute per-signer digest M_(c,j) = T("DogePQ/SegWitSign/v1", suite || clause_idx || C || D_spend). */
uint256 ComputeSegWitP2MRSignDigest(unsigned char suite, unsigned char clauseIndex,
                                    const uint256& keyCommitment, const uint256& spendDigest);

/** Parse witness, validate structure/Merkle/commitments, and compute input verification cost. */
bool ComputeSegWitP2MRInputCost(const CScriptWitness& witness,
                                 const std::vector<unsigned char>& program32,
                                 int64_t& costOut,
                                 ScriptError* serror = nullptr);

/** Full consensus verification for Witness v2 P2MR spends. */
bool VerifySegWitP2MRWitness(const CScriptWitness& witness,
                             const std::vector<unsigned char>& program,
                             const BaseSignatureChecker& checker,
                             ScriptError* serror = nullptr);

/** Standardness check for Witness v2 P2MR spends (rejects annex, unknown leaf versions, reserved suites). */
bool IsSegWitP2MRWitnessStandard(const CScriptWitness& witness,
                                  const std::vector<unsigned char>& program32);

#endif // DOGECOIN_SCRIPT_SEGWIT_P2MR_H
