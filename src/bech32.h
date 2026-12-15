// Copyright (c) 2017, 2021 Pieter Wuille
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_BECH32_H
#define DOGECOIN_BECH32_H

#include "uint256.h"

#include <stdint.h>
#include <string>
#include <vector>

namespace bech32
{

enum class Encoding {
    INVALID,
    BECH32,
    BECH32M,
};

struct DecodeResult {
    Encoding encoding;
    std::string hrp;
    std::vector<uint8_t> data;

    DecodeResult() : encoding(Encoding::INVALID) {}
    DecodeResult(Encoding enc, std::string&& h, std::vector<uint8_t>&& d)
        : encoding(enc), hrp(std::move(h)), data(std::move(d)) {}
};

std::string Encode(Encoding encoding, const std::string& hrp, const std::vector<uint8_t>& values);
DecodeResult Decode(const std::string& str);

/** Encode a BIP 350 Bech32m Witness v2 P2MR address for a 32-byte Merkle root. */
std::string EncodeSegWitP2MRAddress(const std::string& hrp, const uint256& root);

/** Decode a BIP 350 Bech32m Witness v2 P2MR address. Rejects non-BECH32M, wrong HRP,
 *  non-v2 witness versions, and program lengths != 32. */
bool DecodeSegWitP2MRAddress(const std::string& addr, const std::string& expected_hrp, uint256& root_out);

} // namespace bech32

#endif // DOGECOIN_BECH32_H
