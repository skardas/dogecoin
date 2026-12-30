// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#ifndef DOGECOIN_SCRIPT_DIPVERIFY_H
#define DOGECOIN_SCRIPT_DIPVERIFY_H

#include "uint256.h"
#include <cstddef>

namespace dip {
bool Verify(int suite, const unsigned char* pk, size_t n, const unsigned char* sig, size_t m, const uint256& hash);
bool VerifyBackendSelfTest();
}
#endif
