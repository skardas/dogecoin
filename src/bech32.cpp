// Copyright (c) 2017, 2021 Pieter Wuille
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "bech32.h"

#include <algorithm>
#include <cctype>

namespace bech32
{
namespace
{

const char* CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

const int8_t CHARSET_REV[128] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1
};

uint32_t EncodingConstant(Encoding encoding)
{
    if (encoding == Encoding::BECH32) return 1;
    if (encoding == Encoding::BECH32M) return 0x2bc830a3;
    return 0;
}

uint32_t PolyMod(const std::vector<uint8_t>& v)
{
    uint32_t c = 1;
    for (uint8_t v_i : v) {
        uint8_t c0 = c >> 25;
        c = ((c & 0x1ffffff) << 5) ^ v_i;
        if (c0 & 1)  c ^= 0x3b6a57b2;
        if (c0 & 2)  c ^= 0x26508e6d;
        if (c0 & 4)  c ^= 0x1ea119fa;
        if (c0 & 8)  c ^= 0x3d4233dd;
        if (c0 & 16) c ^= 0x2a1462b3;
    }
    return c;
}

inline unsigned char LowerCase(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (c - 'A') + 'a' : c;
}

std::vector<uint8_t> ExpandHRP(const std::string& hrp)
{
    std::vector<uint8_t> ret;
    ret.reserve(hrp.size() * 2 + 1);
    for (unsigned char c : hrp) {
        ret.push_back(c >> 5);
    }
    ret.push_back(0);
    for (unsigned char c : hrp) {
        ret.push_back(c & 0x1f);
    }
    return ret;
}

Encoding VerifyChecksum(const std::string& hrp, const std::vector<uint8_t>& values)
{
    std::vector<uint8_t> enc = ExpandHRP(hrp);
    enc.insert(enc.end(), values.begin(), values.end());
    uint32_t check = PolyMod(enc);
    if (check == EncodingConstant(Encoding::BECH32)) return Encoding::BECH32;
    if (check == EncodingConstant(Encoding::BECH32M)) return Encoding::BECH32M;
    return Encoding::INVALID;
}

std::vector<uint8_t> CreateChecksum(Encoding encoding, const std::string& hrp, const std::vector<uint8_t>& values)
{
    std::vector<uint8_t> enc = ExpandHRP(hrp);
    enc.insert(enc.end(), values.begin(), values.end());
    enc.resize(enc.size() + 6);
    uint32_t mod = PolyMod(enc) ^ EncodingConstant(encoding);
    std::vector<uint8_t> ret(6);
    for (size_t i = 0; i < 6; ++i) {
        ret[i] = (mod >> (5 * (5 - i))) & 31;
    }
    return ret;
}

bool ConvertBits(std::vector<uint8_t>& out, const std::vector<uint8_t>& in, int frombits, int tobits, bool pad)
{
    int acc = 0;
    int bits = 0;
    const int maxv = (1 << tobits) - 1;
    const int max_acc = (1 << (frombits + tobits - 1)) - 1;
    for (uint8_t value : in) {
        if ((value >> frombits) != 0) return false;
        acc = ((acc << frombits) | value) & max_acc;
        bits += frombits;
        while (bits >= tobits) {
            bits -= tobits;
            out.push_back((acc >> bits) & maxv);
        }
    }
    if (pad) {
        if (bits) out.push_back((acc << (tobits - bits)) & maxv);
    } else if (bits >= frombits || ((acc << (tobits - bits)) & maxv)) {
        return false;
    }
    return true;
}

} // namespace

std::string Encode(Encoding encoding, const std::string& hrp, const std::vector<uint8_t>& values)
{
    for (unsigned char c : hrp) {
        if (c < 33 || c > 126 || (c >= 'A' && c <= 'Z')) return "";
    }
    std::vector<uint8_t> checksum = CreateChecksum(encoding, hrp, values);
    std::vector<uint8_t> combined = values;
    combined.insert(combined.end(), checksum.begin(), checksum.end());
    std::string ret = hrp + '1';
    ret.reserve(ret.size() + combined.size());
    for (uint8_t c : combined) {
        if (c >= 32) return "";
        ret += CHARSET[c];
    }
    return ret;
}

DecodeResult Decode(const std::string& str)
{
    bool lower = false, upper = false;
    for (size_t i = 0; i < str.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(str[i]);
        if (c >= 'a' && c <= 'z') lower = true;
        else if (c >= 'A' && c <= 'Z') upper = true;
        else if (c < 33 || c > 126) return DecodeResult();
    }
    if (lower && upper) return DecodeResult();
    size_t pos = str.rfind('1');
    if (str.size() > 90 || pos == std::string::npos || pos == 0 || pos + 7 > str.size()) {
        return DecodeResult();
    }
    std::vector<uint8_t> values(str.size() - 1 - pos);
    for (size_t i = 0; i < values.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(str[i + pos + 1]);
        int8_t rev = (c < 128) ? CHARSET_REV[c] : -1;
        if (rev == -1) return DecodeResult();
        values[i] = static_cast<uint8_t>(rev);
    }
    std::string hrp;
    hrp.reserve(pos);
    for (size_t i = 0; i < pos; ++i) {
        hrp += static_cast<char>(LowerCase(static_cast<unsigned char>(str[i])));
    }
    Encoding result = VerifyChecksum(hrp, values);
    if (result == Encoding::INVALID) return DecodeResult();
    return DecodeResult(result, std::move(hrp), std::vector<uint8_t>(values.begin(), values.end() - 6));
}

std::string EncodeSegWitP2MRAddress(const std::string& hrp, const uint256& root)
{
    std::vector<uint8_t> data;
    data.reserve(53);
    data.push_back(2); // Witness version 2
    std::vector<uint8_t> raw(root.begin(), root.end());
    if (!ConvertBits(data, raw, 8, 5, true)) return "";
    return Encode(Encoding::BECH32M, hrp, data);
}

bool DecodeSegWitP2MRAddress(const std::string& addr, const std::string& expected_hrp, uint256& root_out)
{
    DecodeResult dec = Decode(addr);
    if (dec.encoding != Encoding::BECH32M) return false;
    if (dec.hrp != expected_hrp) return false;
    if (dec.data.empty() || dec.data[0] != 2) return false;
    std::vector<uint8_t> prog;
    if (!ConvertBits(prog, std::vector<uint8_t>(dec.data.begin() + 1, dec.data.end()), 5, 8, false)) {
        return false;
    }
    if (prog.size() != 32) return false;
    std::copy(prog.begin(), prog.end(), root_out.begin());
    return true;
}

} // namespace bech32
