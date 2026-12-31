// MIT license. Recipient parsing for the proposed regtest P2MR profile.
#ifndef DOGECOIN_DIPADDRESS_H
#define DOGECOIN_DIPADDRESS_H
#include "dipflags.h"
#include "script/script.h"
#include <cstring>

inline uint32_t DipPolymod(uint32_t state, unsigned value)
{
    static const uint32_t generators[] = {0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3};
    uint32_t top = state >> 25;
    state = ((state & 0x1ffffff) << 5) ^ value;
    for (unsigned i = 0; i < 5; ++i)
        if (top & (1u << i)) state ^= generators[i];
    return state;
}

inline bool DecodeP2MR(std::string text, CScript& script)
{
    // dcrt + separator + version + 52 payload groups + checksum.
    if (!P2MRScheduled() || text.size() != 64) return false;
    bool lower = false, upper = false;
    for (auto& c : text) {
        if (c < 33 || c > 126) return false;
        if (c >= 'a' && c <= 'z') lower = true;
        if (c >= 'A' && c <= 'Z') { upper = true; c += 'a'-'A'; }
    }
    if ((lower && upper) || text.compare(0,6,std::string(DipHrp()) + "1z")) return false;
    const char* alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    uint32_t check = 1, acc = 0;
    for (int i=0; i<4; ++i) check = DipPolymod(check,text[i]>>5);
    check = DipPolymod(check,0);
    for (int i=0; i<4; ++i) check = DipPolymod(check,text[i]&31);
    std::vector<unsigned char> root;
    int bits = 0;
    for (size_t i=5; i<text.size(); ++i) {
        const char* p = strchr(alphabet,text[i]);
        if (!p) return false;
        check = DipPolymod(check,p-alphabet);
        if (i == 5 || i >= text.size()-6) continue;
        acc = (acc << 5) | (p-alphabet);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            root.push_back(acc >> bits);
        }
    }
    if (check != 0x2bc830a3 || root.size() != 32 || (acc & 15)) return false;
    script = CScript() << OP_2 << root;
    return true;
}
#endif
