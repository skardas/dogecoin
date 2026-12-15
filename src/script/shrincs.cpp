// Regtest-only SHRINCS v0.2.0 verifier. MIT, see COPYING.
// Reference: SHRINCS/shrincs-bip@aba7b302fbd97059a52f06c3feb2acde9d3f56e0.
// Context is selected by the caller from the verification purpose, never from the wire.
#include "script/shrincs.h"
#include "crypto/common.h"
#include "crypto/sha256.h"
#include <algorithm>
#include <array>

namespace {
using Byte = unsigned char;
using Node = std::array<Byte, 16>;
using Digest = std::array<Byte, 32>;

enum Domain : Byte {
    TW_CHAIN = 0, TW_PK = 1, XMSS = 2, FORS = 3, FORS_ROOTS = 4,
    C_CHAIN = 16, C_PK = 17, FXMSS = 18, GRIND = 22
};

Node Truncate(CSHA256 h)
{
    Digest d;
    h.Finalize(d.data());
    Node n;
    std::copy_n(d.begin(), n.size(), n.begin());
    return n;
}

// All reads below follow a complete length check at the entry point.
uint64_t BigEndian(const Byte* p, unsigned len)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < len; ++i) v = (v << 8) | p[i];
    return v;
}

struct Tree {
    CSHA256 prefix;
    Byte layer;
    uint64_t index;

    CSHA256 Address(Domain type, uint32_t a = 0, uint32_t b = 0, uint32_t c = 0) const
    {
        Byte addr[22];
        addr[0] = layer;
        WriteBE64(addr + 1, index);
        addr[9] = type;
        WriteBE32(addr + 10, a);
        WriteBE32(addr + 14, b);
        WriteBE32(addr + 18, c);
        CSHA256 h = prefix;
        h.Write(addr, type == GRIND ? 10 : 22);
        return h;
    }
};

Node Parent(CSHA256 h, const Node& node, const Byte* sibling, bool right)
{
    if (right) h.Write(sibling, 16);
    h.Write(node.data(), 16);
    if (!right) h.Write(sibling, 16);
    return Truncate(h);
}

// WOTS+TW uses three checksum digits. WOTS+C checks the constant sum.
bool RecoverWots(const Tree& t, uint32_t key, const Node& m, const Byte*& sig,
                 bool stateful, Node& result)
{
    unsigned digits[35], sum = 0;
    for (unsigned i = 0; i < 32; ++i) {
        digits[i] = (m[i / 2] >> (i % 2 ? 0 : 4)) & 15;
        sum += digits[i];
    }
    if (stateful && sum != 240) return false;
    const unsigned checksum = 480 - sum;
    for (unsigned i = 0; i < 3; ++i) digits[32 + i] = (checksum >> (8 - 4 * i)) & 15;
    CSHA256 pk = t.Address(stateful ? C_PK : TW_PK, key);
    for (unsigned i = 0; i < (stateful ? 32u : 35u); ++i) {
        Node n;
        std::copy_n(sig, 16, n.begin());
        sig += 16;
        for (unsigned j = digits[i]; j < 15; ++j)
            n = Truncate(t.Address(stateful ? C_CHAIN : TW_CHAIN, key, i, j).Write(n.data(), 16));
        pk.Write(n.data(), 16);
    }
    result = Truncate(pk);
    return true;
}

Node Stateless(Tree t, const Digest& d, const Byte*& sig)
{
    t.index = BigEndian(d.data() + 17, 5) & ((uint64_t(1) << 36) - 1);
    uint32_t key = BigEndian(d.data() + 22, 2) & 511;
    CSHA256 roots = t.Address(FORS_ROOTS, key);
    // The first 130 bits encode ten big-endian 13-bit FORS indices.
    for (unsigned i = 0; i < 10; ++i) {
        uint32_t pos = i;
        for (unsigned bit = i * 13; bit < (i + 1) * 13; ++bit)
            pos = (pos << 1) | ((d[bit / 8] >> (7 - bit % 8)) & 1);
        Node n = Truncate(t.Address(FORS, key, 0, pos).Write(sig, 16));
        sig += 16;
        for (unsigned level = 1; level <= 13; ++level) {
            n = Parent(t.Address(FORS, key, level, pos >> 1), n, sig, pos & 1);
            pos >>= 1;
            sig += 16;
        }
        roots.Write(n.data(), 16);
    }
    Node root = Truncate(roots);
    for (t.layer = 0; t.layer < 5; ++t.layer) {
        Node wots;
        RecoverWots(t, key, root, sig, false, wots);
        root = wots;
        for (unsigned level = 1; level <= 9; ++level) {
            root = Parent(t.Address(XMSS, 0, level, key >> 1), root, sig, key & 1);
            key >>= 1;
            sig += 16;
        }
        key = t.index & 511;
        t.index >>= 9;
    }
    return root;
}
} // namespace

bool VerifyShrincs(const std::vector<Byte>& pk, const std::vector<Byte>& signature,
                   const uint256& msg, ShrincsPurpose purpose)
{
    if (pk.size() != 48 || signature.empty() ||
        signature.size() != ShrincsSignatureSize(signature[0])) return false;

    const Byte zeros[48] = {};
    const Byte* R = signature.data() + 1;
    const Byte* sig = R + 16;
    Tree t{CSHA256(), 0, 0};
    t.prefix.Write(pk.data(), 16).Write(zeros, 48);
    const bool stateful = signature[0] != 255;
    static const Byte spend[] = "dogecoin/p2mr/v1";
    static const Byte pop[] = "dogecoin/migration-pop/v1";
    static const Byte segwit_spend[] = "dogecoin/segwit-p2mr/v1";
    const Byte* context = nullptr;
    size_t context_len = 0;
    if (purpose == ShrincsPurpose::MigrationPoP) {
        if (stateful) return false;
        context = pop;
        context_len = sizeof(pop) - 1;
    } else if (purpose == ShrincsPurpose::Spend) {
        context = spend;
        context_len = sizeof(spend) - 1;
    } else if (purpose == ShrincsPurpose::SegWitSpend) {
        context = segwit_spend;
        context_len = sizeof(segwit_spend) - 1;
    } else {
        return false;
    }
    const Byte prefix[] = {0, static_cast<Byte>(context_len)};
    const Byte* expected = pk.data() + (stateful ? 32 : 16);
    const Byte* other = pk.data() + (stateful ? 16 : 32);
    CSHA256 outer;
    outer.Write(R, 16).Write(pk.data(), 16);
    CSHA256 inner = outer;
    inner.Write(expected, 16);
    Byte leaf[9] = {};
    if (stateful) {
        t.layer = signature[0];
        const unsigned depth = 255 - t.layer;
        const unsigned width = depth >= 64 ? 8 : (depth + 7) / 8;
        t.index = BigEndian(sig, width);
        sig += width;
        if (depth < 64 && (t.index >> depth) != 0) return false;
        leaf[0] = t.layer;
        WriteBE64(leaf + 1, t.index);
        inner.Write(leaf, 9);
    }
    Digest d;
    inner.Write(prefix, 2).Write(context, prefix[1]).Write(other, 16).Write(msg.begin(), 32).Finalize(d.data());
    outer.Write(d.data(), 32).Write(leaf, stateful ? 9 : 4).Finalize(d.data());

    Node root;
    if (!stateful) {
        root = Stateless(t, d, sig);
    } else {
        Node mapped = Truncate(t.Address(GRIND).Write(d.data(), 32).Write(zeros, 8).Write(sig, 2));
        sig += 2;
        if (!RecoverWots(t, 0, mapped, sig, true, root)) return false;
        while (t.layer < 255) {
            const bool right = t.index & 1;
            t.index >>= 1;
            ++t.layer;
            root = Parent(t.Address(FXMSS), root, sig, right);
            sig += 16;
        }
    }
    return sig == signature.data() + signature.size() && std::equal(root.begin(), root.end(), expected);
}
