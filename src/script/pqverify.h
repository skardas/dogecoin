// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// PQ prototype (regtest only): signature verifiers for Dogecoin P2MR suites.
// NOT reviewed for production use.

#ifndef DOGECOIN_SCRIPT_PQVERIFY_H
#define DOGECOIN_SCRIPT_PQVERIFY_H

#include "uint256.h"

#include <vector>

/** Verify a P2MR suite signature over the 32-byte SpendMsg. Unknown or
 *  unavailable suites (e.g. Falcon without liboqs) return false. */
bool PQVerifySignature(unsigned char suite, const std::vector<unsigned char>& pubkey,
                       const std::vector<unsigned char>& sig, const uint256& msg);

// Only the destination S signature. Caller must independently establish M and legacy ownership.
bool VerifyShrincsPoP(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig,
                      const uint256& migrationDigest);

/** True if this build can verify the given suite. */
bool PQSuiteAvailable(unsigned char suite);

// Selected profile only. Legacy requires P, witness requires H. Run after ECC initialization.
bool CheckP2MRBackends(bool legacy = false);

#endif // DOGECOIN_SCRIPT_PQVERIFY_H
