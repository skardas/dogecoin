// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
//
// Wallet-side signers for the DIP P2MR suites. Every signature is checked
// with the node's own verifier (dip::Verify) before it is returned.
// SHRINCS is a port of DogeGo pqcrypto/shrincs (SHRINCS v0.2.0).
#ifndef DOGECOIN_WALLET_DIPSIGN_H
#define DOGECOIN_WALLET_DIPSIGN_H

#include "uint256.h"

#include <cstdint>
#include <set>
#include <vector>

namespace dipsign {
typedef std::vector<unsigned char> Bytes;

enum Suite : unsigned char { SUITE_SHRINCS = 4, SUITE_P521 = 5, SUITE_FALCON = 6 };

// Number of stateful SHRINCS signatures per key (unbalanced FXMSS, depth 8).
static const uint32_t SHRINCS_STATEFUL_CAPACITY = 9;

// Derive the public key of `suite` from 32 bytes of wallet secret material.
// The same secret always yields the same key.
bool DerivePublicKey(Suite suite, const unsigned char secret[32], Bytes& pub);

// Sign a 32-byte DogePQ signer digest. For SHRINCS, `counter` selects a
// stateful leaf; pass -1 for a stateless signature. The derived public key
// must equal `pub`.
bool Sign(Suite suite, const unsigned char secret[32], const Bytes& pub,
          const uint256& msg, int counter, Bytes& sig);

// BIP327 untweaked KeyAgg + BIP340 signature for PMKB when the wallet holds
// every legacy key. `keys` are 32-byte secp256k1 secret keys.
bool JointSign(const std::vector<std::vector<unsigned char> >& keys, const uint256& msg,
               unsigned char sig[64]);
}

#endif
