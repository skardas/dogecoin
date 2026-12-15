// Regtest only. SHRINCS 0.2.0, fixed purpose-specific contexts, 32-byte DogePQ messages.
#ifndef DOGECOIN_SCRIPT_SHRINCS_H
#define DOGECOIN_SCRIPT_SHRINCS_H

#include "uint256.h"
#include <vector>

inline size_t ShrincsSignatureSize(unsigned char indicator)
{
    if (indicator == 255) return 5777;
    const unsigned depth = 255 - indicator;
    return 17 + (depth >= 64 ? 8 : (depth + 7) / 8) + 514 + 16 * depth;
}

enum class ShrincsPurpose { Spend, MigrationPoP, SegWitSpend };

bool VerifyShrincs(const std::vector<unsigned char>& key,
                   const std::vector<unsigned char>& signature, const uint256& msg,
                   ShrincsPurpose purpose = ShrincsPurpose::Spend);
#endif
