// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
#include "wallet/dipsign.h"

#include "crypto/common.h"
#include "crypto/hmac_sha256.h"
#include "crypto/hmac_sha512.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "random.h"
#include "script/dipverify.h"
#include "support/cleanse.h"
#include "sync.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <oqs/oqs.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <memory>

namespace dipsign {
namespace {

void PutBE16(unsigned char* p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
uint16_t GetBE16(const unsigned char* p) { return uint16_t(p[0]) << 8 | p[1]; }

// ---- Deterministic expansion of wallet secret material ----

class Expander
{
    unsigned char key[32];
    unsigned char label;
    uint32_t block = 0;
    unsigned char buf[64];
    size_t used = 64;

public:
    Expander(const unsigned char secret[32], unsigned char labelIn) : label(labelIn)
    {
        memcpy(key, secret, 32);
    }
    ~Expander()
    {
        memory_cleanse(key, sizeof(key));
        memory_cleanse(buf, sizeof(buf));
    }
    void Read(unsigned char* out, size_t len)
    {
        static const char tag[] = "DogePQ/CoreWallet/v1";
        while (len) {
            if (used == 64) {
                unsigned char ctr[5] = {label};
                WriteBE32(ctr + 1, block++);
                CHMAC_SHA512(key, 32).Write((const unsigned char*)tag, sizeof(tag) - 1).Write(ctr, 5).Finalize(buf);
                used = 0;
            }
            const size_t n = std::min(len, size_t(64) - used);
            memcpy(out, buf + used, n);
            used += n;
            out += n;
            len -= n;
        }
    }
};

// ---- SHRINCS v0.2.0 (port of DogeGo pqcrypto/shrincs) ----

typedef std::array<unsigned char, 16> Node;

enum : unsigned char {
    WOTS_TW_HASH = 0, WOTS_TW_PK = 1, XMSS_TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4,
    WOTS_TW_PRF = 5, FORS_PRF = 6, WOTS_C_HASH = 16, WOTS_C_PK = 17, FXMSS_TREE = 18,
    WOTS_C_PRF = 21, WOTS_C_GRIND = 22
};

const unsigned FXMSS_HEIGHT = 255, FXMSS_DEPTH = 8;
const unsigned LAYERS = 5, XMSS_HEIGHT = 9, XMSS_LEAVES = 1 << XMSS_HEIGHT;
const unsigned WOTS_TW_LEN = 35, WOTS_C_LEN = 32, WOTS_C_SUM = 240;
const size_t WOTS_TW_BYTES = WOTS_TW_LEN * 16, XMSS_SIG_BYTES = WOTS_TW_BYTES + 16 * XMSS_HEIGHT;
const unsigned FORS_HEIGHT = 13, FORS_LEAVES = 1 << FORS_HEIGHT, FORS_COUNT = 10;
const size_t FORS_SIG_BYTES = 16 * FORS_COUNT * (FORS_HEIGHT + 1);
const size_t STATELESS_SIG_BYTES = 1 + 16 + FORS_SIG_BYTES + LAYERS * XMSS_SIG_BYTES;
const char CONTEXT[] = "dogecoin/segwit-p2mr/v1";

struct Addr {
    unsigned char b[22];
    Addr(unsigned height, uint64_t index, unsigned char type, uint32_t w1, uint32_t w2, uint32_t w3)
    {
        b[0] = height;
        WriteBE64(b + 1, index);
        b[9] = type;
        WriteBE32(b + 10, w1);
        WriteBE32(b + 14, w2);
        WriteBE32(b + 18, w3);
    }
};

Node Truncate(CSHA256& h)
{
    unsigned char d[32];
    h.Finalize(d);
    Node n;
    std::copy(d, d + 16, n.begin());
    return n;
}

// SHA256(pk_seed || 0^48 || ADRS || M), truncated to 16 bytes.
struct Tweak {
    CSHA256 prefix;
    explicit Tweak(const Node& pkSeed)
    {
        const unsigned char zeros[48] = {};
        prefix.Write(pkSeed.data(), 16).Write(zeros, 48);
    }
    Node H1(const Addr& a, const Node& m) const
    {
        CSHA256 h = prefix;
        h.Write(a.b, 22).Write(m.data(), 16);
        return Truncate(h);
    }
    Node H2(const Addr& a, const Node& l, const Node& r) const
    {
        CSHA256 h = prefix;
        h.Write(a.b, 22).Write(l.data(), 16).Write(r.data(), 16);
        return Truncate(h);
    }
    Node HL(const Addr& a, const unsigned char* m, size_t len) const
    {
        CSHA256 h = prefix;
        h.Write(a.b, 22).Write(m, len);
        return Truncate(h);
    }
    Node Grind(unsigned height, uint64_t index, const unsigned char digest[32], uint16_t counter) const
    {
        Addr a(height, index, WOTS_C_GRIND, 0, 0, 0);
        unsigned char tail[10] = {};
        PutBE16(tail + 8, counter);
        CSHA256 h = prefix;
        h.Write(a.b, 10).Write(digest, 32).Write(tail, 10);
        return Truncate(h);
    }
    Node Chain(Node n, unsigned start, unsigned stop, unsigned height, uint64_t index,
               unsigned char type, uint32_t kp, uint32_t ci) const
    {
        for (unsigned j = start; j < stop; ++j) n = H1(Addr(height, index, type, kp, ci, j), n);
        return n;
    }
};

unsigned Nibble(const unsigned char* b, unsigned i) { return (b[i / 2] >> (i % 2 ? 0 : 4)) & 15; }

struct ShrincsKey {
    Node skSeed, skPrf, pkSeed, slRoot, sfRoot;
    Node right[FXMSS_DEPTH + 1], left[FXMSS_DEPTH + 1];

    ~ShrincsKey()
    {
        memory_cleanse(skSeed.data(), 16);
        memory_cleanse(skPrf.data(), 16);
    }

    Node TwSecret(const Tweak& t, unsigned layer, uint64_t tree, uint32_t kp, uint32_t i) const
    {
        return t.H1(Addr(layer, tree, WOTS_TW_PRF, kp, i, 0), skSeed);
    }
    Node TwPk(const Tweak& t, unsigned layer, uint64_t tree, uint32_t kp) const
    {
        unsigned char tips[WOTS_TW_BYTES];
        for (uint32_t i = 0; i < WOTS_TW_LEN; ++i) {
            Node n = t.Chain(TwSecret(t, layer, tree, kp, i), 0, 15, layer, tree, WOTS_TW_HASH, kp, i);
            memcpy(tips + 16 * i, n.data(), 16);
        }
        return t.HL(Addr(layer, tree, WOTS_TW_PK, kp, 0, 0), tips, sizeof(tips));
    }
    void TwSign(const Tweak& t, unsigned char* dst, const Node& m, unsigned layer, uint64_t tree, uint32_t kp) const
    {
        unsigned d[WOTS_TW_LEN], sum = 0;
        for (unsigned i = 0; i < 32; ++i) sum += d[i] = Nibble(m.data(), i);
        const unsigned cs = 480 - sum;
        d[32] = (cs >> 8) & 15;
        d[33] = (cs >> 4) & 15;
        d[34] = cs & 15;
        for (uint32_t i = 0; i < WOTS_TW_LEN; ++i) {
            Node n = t.Chain(TwSecret(t, layer, tree, kp, i), 0, d[i], layer, tree, WOTS_TW_HASH, kp, i);
            memcpy(dst + 16 * i, n.data(), 16);
        }
    }
    Node CSecret(const Tweak& t, unsigned height, uint64_t index, uint32_t i) const
    {
        return t.H1(Addr(height, index, WOTS_C_PRF, FXMSS_DEPTH << 16, i, 0), skSeed);
    }
    Node CPk(const Tweak& t, unsigned height, uint64_t index) const
    {
        unsigned char tips[WOTS_C_LEN * 16];
        for (uint32_t i = 0; i < WOTS_C_LEN; ++i) {
            Node n = t.Chain(CSecret(t, height, index, i), 0, 15, height, index, WOTS_C_HASH, 0, i);
            memcpy(tips + 16 * i, n.data(), 16);
        }
        return t.HL(Addr(height, index, WOTS_C_PK, 0, 0, 0), tips, sizeof(tips));
    }
    bool CSign(const Tweak& t, unsigned char* dst, const unsigned char digest[32], unsigned height, uint64_t index) const
    {
        for (uint32_t c = 0; c < 65536; ++c) {
            const Node h = t.Grind(height, index, digest, c);
            unsigned d[WOTS_C_LEN], sum = 0;
            for (unsigned i = 0; i < WOTS_C_LEN; ++i) sum += d[i] = Nibble(h.data(), i);
            if (sum != WOTS_C_SUM) continue;
            PutBE16(dst, c);
            for (uint32_t i = 0; i < WOTS_C_LEN; ++i) {
                Node n = t.Chain(CSecret(t, height, index, i), 0, d[i], height, index, WOTS_C_HASH, 0, i);
                memcpy(dst + 2 + 16 * i, n.data(), 16);
            }
            return true;
        }
        return false;
    }

    // Reduce a full level to its root, writing the authentication path of idx.
    template <typename F>
    static Node Merkle(const Tweak& t, unsigned char* dst, std::vector<Node>& level, uint32_t idx, F addr)
    {
        size_t len = level.size();
        for (uint32_t h = 1; len > 1; ++h) {
            memcpy(dst + 16 * (h - 1), level[idx ^ 1].data(), 16);
            for (size_t i = 0; i < len / 2; ++i)
                level[i] = t.H2(addr(h, uint32_t(i)), level[2 * i], level[2 * i + 1]);
            len /= 2;
            idx >>= 1;
        }
        return level[0];
    }
    Node XmssSign(const Tweak& t, unsigned char* dst, const Node& m, unsigned layer, uint64_t tree, uint32_t kp) const
    {
        std::vector<Node> level(XMSS_LEAVES);
        for (uint32_t i = 0; i < XMSS_LEAVES; ++i) level[i] = TwPk(t, layer, tree, i);
        TwSign(t, dst, m, layer, tree, kp);
        return Merkle(t, dst + WOTS_TW_BYTES, level, kp,
                      [&](uint32_t h, uint32_t i) { return Addr(layer, tree, XMSS_TREE, 0, h, i); });
    }
    Node ForsSign(const Tweak& t, unsigned char* dst, const unsigned char* d, uint64_t tree, uint32_t kp) const
    {
        unsigned char roots[FORS_COUNT * 16];
        std::vector<Node> level(FORS_LEAVES);
        for (uint32_t i = 0; i < FORS_COUNT; ++i) {
            uint32_t idx = 0;
            for (unsigned bit = i * FORS_HEIGHT; bit < (i + 1) * FORS_HEIGHT; ++bit)
                idx = (idx << 1) | ((d[bit / 8] >> (7 - bit % 8)) & 1);
            const uint32_t base = i * FORS_LEAVES;
            for (uint32_t j = 0; j < FORS_LEAVES; ++j) {
                const Node sk = t.H1(Addr(0, tree, FORS_PRF, kp, 0, base + j), skSeed);
                level[j] = t.H1(Addr(0, tree, FORS_TREE, kp, 0, base + j), sk);
            }
            unsigned char* out = dst + i * 16 * (FORS_HEIGHT + 1);
            const Node sk = t.H1(Addr(0, tree, FORS_PRF, kp, 0, base + idx), skSeed);
            memcpy(out, sk.data(), 16);
            const Node root = Merkle(t, out + 16, level, idx, [&](uint32_t h, uint32_t n) {
                return Addr(0, tree, FORS_TREE, kp, h, (i << (FORS_HEIGHT - h)) + n);
            });
            memcpy(roots + 16 * i, root.data(), 16);
        }
        return t.HL(Addr(0, tree, FORS_ROOTS, kp, 0, 0), roots, sizeof(roots));
    }

    explicit ShrincsKey(const unsigned char seed[48])
    {
        std::copy(seed, seed + 16, skSeed.begin());
        std::copy(seed + 16, seed + 32, skPrf.begin());
        std::copy(seed + 32, seed + 48, pkSeed.begin());
        const Tweak t(pkSeed);
        std::vector<unsigned char> scratch(XMSS_SIG_BYTES);
        slRoot = XmssSign(t, scratch.data(), Node(), LAYERS - 1, 0, 0);
        for (unsigned k = 1; k <= FXMSS_DEPTH; ++k) right[k] = CPk(t, FXMSS_HEIGHT - k, 1);
        left[FXMSS_DEPTH] = CPk(t, FXMSS_HEIGHT - FXMSS_DEPTH, 0);
        for (int k = FXMSS_DEPTH - 1; k >= 0; --k)
            left[k] = t.H2(Addr(FXMSS_HEIGHT - k, 0, FXMSS_TREE, 0, 0, 0), left[k + 1], right[k + 1]);
        sfRoot = left[0];
    }

    Bytes Public() const
    {
        Bytes pk(pkSeed.begin(), pkSeed.end());
        pk.insert(pk.end(), slRoot.begin(), slRoot.end());
        pk.insert(pk.end(), sfRoot.begin(), sfRoot.end());
        return pk;
    }

    static Bytes Contextualize(const Node& root, const uint256& msg)
    {
        Bytes b{0, (unsigned char)(sizeof(CONTEXT) - 1)};
        b.insert(b.end(), CONTEXT, CONTEXT + sizeof(CONTEXT) - 1);
        b.insert(b.end(), root.begin(), root.end());
        b.insert(b.end(), msg.begin(), msg.end());
        return b;
    }

    // SHA256(R || pk_seed || SHA256(R || pk_seed || root || leaf || m) || suffix)
    void HMsg(const Node& r, const Node& root, const unsigned char* leaf, size_t leafLen,
              const Bytes& m, const unsigned char* suffix, size_t suffixLen, unsigned char out[32]) const
    {
        unsigned char inner[32];
        CSHA256().Write(r.data(), 16).Write(pkSeed.data(), 16).Write(root.data(), 16)
            .Write(leaf, leafLen).Write(m.data(), m.size()).Finalize(inner);
        CSHA256().Write(r.data(), 16).Write(pkSeed.data(), 16).Write(inner, 32)
            .Write(suffix, suffixLen).Finalize(out);
    }

    bool SignStateful(const uint256& msg, uint32_t counter, Bytes& sig) const
    {
        if (counter > FXMSS_DEPTH) return false;
        const uint64_t index = counter == FXMSS_DEPTH ? 0 : 1;
        const unsigned depth = counter == FXMSS_DEPTH ? FXMSS_DEPTH : counter + 1;
        const unsigned height = FXMSS_HEIGHT - depth;
        unsigned char leaf[9];
        leaf[0] = height;
        WriteBE64(leaf + 1, index);
        const Bytes bound = Contextualize(slRoot, msg);
        unsigned char hkey[64];
        memcpy(hkey, skPrf.data(), 16);
        memset(hkey + 16, 0xff, 48);
        unsigned char mac[32];
        CHMAC_SHA256(hkey, 64).Write(pkSeed.data(), 16).Write(leaf, 9).Write(bound.data(), bound.size()).Finalize(mac);
        memory_cleanse(hkey, sizeof(hkey));
        Node r;
        std::copy(mac, mac + 16, r.begin());
        unsigned char digest[32];
        HMsg(r, sfRoot, leaf, 9, bound, leaf, 9, digest);

        const unsigned width = (std::min(depth, 64u) + 7) / 8;
        sig.assign(17 + width + 2 + 16 * WOTS_C_LEN + 16 * depth, 0);
        sig[0] = height;
        std::copy(r.begin(), r.end(), sig.begin() + 1);
        unsigned char ib[8];
        WriteBE64(ib, index);
        std::copy(ib + 8 - width, ib + 8, sig.begin() + 17);
        size_t off = 17 + width;
        const Tweak t(pkSeed);
        if (!CSign(t, &sig[off], digest, height, index)) return false;
        off += 2 + 16 * WOTS_C_LEN;
        for (unsigned level = 0; level < depth; ++level) {
            const uint64_t sibling = (index >> level) ^ 1;
            const Node& n = sibling == 1 ? right[depth - level] : left[depth - level];
            std::copy(n.begin(), n.end(), sig.begin() + off);
            off += 16;
        }
        return off == sig.size();
    }

    void SignStateless(const uint256& msg, Bytes& sig) const
    {
        unsigned char rand[16];
        GetStrongRandBytes(rand, sizeof(rand)); // hedged variant
        const Bytes cmsg = Contextualize(sfRoot, msg);
        unsigned char mac[32];
        CHMAC_SHA256(skPrf.data(), 16).Write(rand, 16).Write(cmsg.data(), cmsg.size()).Finalize(mac);
        Node r;
        std::copy(mac, mac + 16, r.begin());
        const unsigned char zeros[4] = {};
        unsigned char digest[32];
        HMsg(r, slRoot, nullptr, 0, cmsg, zeros, 4, digest);

        sig.assign(STATELESS_SIG_BYTES, 0);
        sig[0] = 0xff;
        std::copy(r.begin(), r.end(), sig.begin() + 1);
        uint64_t tree = 0;
        for (unsigned i = 17; i < 22; ++i) tree = (tree << 8) | digest[i];
        tree &= (uint64_t(1) << 36) - 1;
        uint32_t kp = GetBE16(digest + 22) & (XMSS_LEAVES - 1);
        const Tweak t(pkSeed);
        Node root = ForsSign(t, &sig[17], digest, tree, kp);
        size_t off = 17 + FORS_SIG_BYTES;
        for (unsigned layer = 0; layer < LAYERS; ++layer) {
            root = XmssSign(t, &sig[off], root, layer, tree, kp);
            off += XMSS_SIG_BYTES;
            kp = tree & (XMSS_LEAVES - 1);
            tree >>= XMSS_HEIGHT;
        }
    }
};

std::unique_ptr<ShrincsKey> MakeShrincs(const unsigned char secret[32])
{
    unsigned char seed[48];
    Expander(secret, SUITE_SHRINCS).Read(seed, sizeof(seed));
    std::unique_ptr<ShrincsKey> key(new ShrincsKey(seed));
    memory_cleanse(seed, sizeof(seed));
    return key;
}

// ---- P-521 ECDSA (SHA-512 over the signer digest, low-S, fixed width) ----

typedef std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> EcKey;
typedef std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> Big;

EcKey MakeP521(const unsigned char secret[32])
{
    EcKey key(EC_KEY_new_by_curve_name(NID_secp521r1), EC_KEY_free);
    if (!key) return key;
    const EC_GROUP* group = EC_KEY_get0_group(key.get());
    const BIGNUM* order = EC_GROUP_get0_order(group);
    Expander stream(secret, SUITE_P521);
    unsigned char raw[66];
    Big d(BN_new(), BN_clear_free);
    // Rejection sampling of a 521-bit scalar in [1, n).
    for (int tries = 0; d && tries < 64; ++tries) {
        stream.Read(raw, sizeof(raw));
        raw[0] &= 0x01;
        if (!BN_bin2bn(raw, sizeof(raw), d.get())) break;
        if (BN_is_zero(d.get()) || BN_cmp(d.get(), order) >= 0) continue;
        BN_set_flags(d.get(), BN_FLG_CONSTTIME);
        std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> pub(EC_POINT_new(group), EC_POINT_free);
        memory_cleanse(raw, sizeof(raw));
        if (pub && EC_POINT_mul(group, pub.get(), d.get(), nullptr, nullptr, nullptr) &&
            EC_KEY_set_private_key(key.get(), d.get()) && EC_KEY_set_public_key(key.get(), pub.get()))
            return key;
        break;
    }
    memory_cleanse(raw, sizeof(raw));
    return EcKey(nullptr, EC_KEY_free);
}

bool P521Public(const EC_KEY* key, Bytes& pub)
{
    pub.assign(67, 0);
    return EC_POINT_point2oct(EC_KEY_get0_group(key), EC_KEY_get0_public_key(key),
                              POINT_CONVERSION_COMPRESSED, pub.data(), pub.size(), nullptr) == 67;
}

bool P521Sign(const EC_KEY* key, const uint256& msg, Bytes& sig)
{
    unsigned char digest[64];
    CSHA512().Write(msg.begin(), 32).Finalize(digest);
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> s(
        ECDSA_do_sign(digest, sizeof(digest), const_cast<EC_KEY*>(key)), ECDSA_SIG_free);
    if (!s) return false;
    const BIGNUM *r = nullptr, *sv = nullptr;
    ECDSA_SIG_get0(s.get(), &r, &sv);
    const BIGNUM* order = EC_GROUP_get0_order(EC_KEY_get0_group(key));
    Big half(BN_dup(order), BN_clear_free), low(BN_dup(sv), BN_clear_free);
    if (!half || !low || !BN_rshift1(half.get(), half.get())) return false;
    if (BN_cmp(low.get(), half.get()) > 0 && !BN_sub(low.get(), order, low.get())) return false;
    sig.assign(132, 0);
    return BN_bn2binpad(r, sig.data(), 66) == 66 && BN_bn2binpad(low.get(), sig.data() + 66, 66) == 66;
}

// ---- Falcon-padded-1024 through liboqs ----

CCriticalSection csOqsRandom;
Expander* oqsStream = nullptr;
void OqsStream(uint8_t* out, size_t len) { oqsStream->Read(out, len); }

// Keygen reads its seed from the deterministic stream. Signing uses the
// system RNG, as Falcon signatures must use fresh randomness.
bool FalconKeys(const unsigned char secret[32], Bytes& pk, Bytes* sk)
{
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> falcon(
        OQS_SIG_new(OQS_SIG_alg_falcon_padded_1024), OQS_SIG_free);
    if (!falcon || falcon->length_public_key != 1793) return false;
    Bytes secretKey(falcon->length_secret_key);
    pk.assign(falcon->length_public_key, 0);
    OQS_STATUS status;
    {
        LOCK(csOqsRandom);
        Expander stream(secret, SUITE_FALCON);
        oqsStream = &stream;
        OQS_randombytes_custom_algorithm(OqsStream);
        status = OQS_SIG_keypair(falcon.get(), pk.data(), secretKey.data());
        OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
        oqsStream = nullptr;
    }
    if (status != OQS_SUCCESS) return false;
    if (sk) sk->swap(secretKey);
    memory_cleanse(secretKey.data(), secretKey.size());
    return true;
}

bool FalconSign(const Bytes& sk, const uint256& msg, Bytes& sig)
{
    std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> falcon(
        OQS_SIG_new(OQS_SIG_alg_falcon_padded_1024), OQS_SIG_free);
    if (!falcon) return false;
    sig.assign(falcon->length_signature, 0);
    size_t len = sig.size();
    LOCK(csOqsRandom);
    if (OQS_SIG_sign(falcon.get(), sig.data(), &len, msg.begin(), 32, sk.data()) != OQS_SUCCESS) return false;
    return len == 1280;
}

// ---- BIP340 helpers over secp256k1 ----

uint256 Tagged(const char* tag, const std::vector<const Bytes*>& parts)
{
    unsigned char t[32];
    CSHA256().Write((const unsigned char*)tag, strlen(tag)).Finalize(t);
    CSHA256 h;
    h.Write(t, 32).Write(t, 32);
    for (const Bytes* p : parts) h.Write(p->data(), p->size());
    uint256 out;
    h.Finalize(out.begin());
    return out;
}
} // namespace

bool DerivePublicKey(Suite suite, const unsigned char secret[32], Bytes& pub)
{
    switch (suite) {
    case SUITE_SHRINCS:
        pub = MakeShrincs(secret)->Public();
        return true;
    case SUITE_P521: {
        EcKey key = MakeP521(secret);
        return key && P521Public(key.get(), pub);
    }
    case SUITE_FALCON:
        return FalconKeys(secret, pub, nullptr);
    }
    return false;
}

bool Sign(Suite suite, const unsigned char secret[32], const Bytes& pub,
          const uint256& msg, int counter, Bytes& sig)
{
    sig.clear();
    switch (suite) {
    case SUITE_SHRINCS: {
        std::unique_ptr<ShrincsKey> key = MakeShrincs(secret);
        if (key->Public() != pub) return false;
        if (counter < 0) key->SignStateless(msg, sig);
        else if (!key->SignStateful(msg, counter, sig)) return false;
        break;
    }
    case SUITE_P521: {
        EcKey key = MakeP521(secret);
        Bytes derived;
        if (!key || !P521Public(key.get(), derived) || derived != pub || !P521Sign(key.get(), msg, sig))
            return false;
        break;
    }
    case SUITE_FALCON: {
        Bytes derived, sk;
        const bool ok = FalconKeys(secret, derived, &sk) && derived == pub && FalconSign(sk, msg, sig);
        memory_cleanse(sk.data(), sk.size());
        if (!ok) return false;
        break;
    }
    default:
        return false;
    }
    // Never return a signature the node would reject.
    return !sig.empty() && dip::Verify(suite, pub.data(), pub.size(), sig.data(), sig.size(), msg);
}

bool JointSign(const std::vector<std::vector<unsigned char> >& keys, const uint256& msg, unsigned char out[64])
{
    typedef std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> Point;
    std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> group(EC_GROUP_new_by_curve_name(NID_secp256k1), EC_GROUP_free);
    std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> ctx(BN_CTX_new(), BN_CTX_free);
    if (!group || !ctx || keys.empty()) return false;
    const EC_GROUP* g = group.get();
    BN_CTX* c = ctx.get();
    const BIGNUM* n = EC_GROUP_get0_order(g);

    // Signer list: compressed points, sorted, unique (BIP327 KeyAgg input).
    std::map<Bytes, Big> signers;
    for (const auto& k : keys) {
        Big x(BN_bin2bn(k.data(), k.size(), nullptr), BN_clear_free);
        Point p(EC_POINT_new(g), EC_POINT_free);
        Bytes compressed(33);
        if (k.size() != 32 || !x || !p || BN_is_zero(x.get()) || BN_cmp(x.get(), n) >= 0) return false;
        BN_set_flags(x.get(), BN_FLG_CONSTTIME);
        if (!EC_POINT_mul(g, p.get(), x.get(), nullptr, nullptr, c) ||
            EC_POINT_point2oct(g, p.get(), POINT_CONVERSION_COMPRESSED, compressed.data(), 33, c) != 33)
            return false;
        if (!signers.count(compressed)) signers.emplace(compressed, std::move(x));
    }
    Bytes list;
    for (const auto& s : signers) list.insert(list.end(), s.first.begin(), s.first.end());
    const uint256 l = Tagged("KeyAgg list", {&list});
    const Bytes lb(l.begin(), l.end());

    Big d(BN_new(), BN_clear_free), a(BN_new(), BN_clear_free), term(BN_new(), BN_clear_free);
    if (!d || !a || !term) return false;
    BN_zero(d.get());
    unsigned index = 0;
    for (const auto& s : signers) {
        if (index++ == 1) {
            BN_one(a.get());
        } else {
            const uint256 h = Tagged("KeyAgg coefficient", {&lb, &s.first});
            if (!BN_bin2bn(h.begin(), 32, a.get())) return false;
        }
        if (!BN_mod_mul(term.get(), a.get(), s.second.get(), n, c) ||
            !BN_mod_add(d.get(), d.get(), term.get(), n, c)) return false;
    }
    BN_set_flags(d.get(), BN_FLG_CONSTTIME);
    Point q(EC_POINT_new(g), EC_POINT_free), r(EC_POINT_new(g), EC_POINT_free);
    unsigned char qc[33], rc[33];
    if (!q || !r || BN_is_zero(d.get()) || !EC_POINT_mul(g, q.get(), d.get(), nullptr, nullptr, c) ||
        EC_POINT_point2oct(g, q.get(), POINT_CONVERSION_COMPRESSED, qc, 33, c) != 33) return false;
    if (qc[0] == 3 && !BN_sub(d.get(), n, d.get())) return false;

    // BIP340 signing with auxiliary randomness.
    Bytes aux(32), t(32), qx(qc + 1, qc + 33), m(msg.begin(), msg.end());
    GetStrongRandBytes(aux.data(), 32);
    const uint256 auxHash = Tagged("BIP0340/aux", {&aux});
    if (BN_bn2binpad(d.get(), t.data(), 32) != 32) return false;
    for (int i = 0; i < 32; ++i) t[i] ^= auxHash.begin()[i];
    const uint256 nonce = Tagged("BIP0340/nonce", {&t, &qx, &m});
    memory_cleanse(t.data(), t.size());
    Big k(BN_bin2bn(nonce.begin(), 32, nullptr), BN_clear_free), e(BN_new(), BN_clear_free), s(BN_new(), BN_clear_free);
    if (!k || !e || !s || !BN_nnmod(k.get(), k.get(), n, c) || BN_is_zero(k.get())) return false;
    BN_set_flags(k.get(), BN_FLG_CONSTTIME);
    if (!EC_POINT_mul(g, r.get(), k.get(), nullptr, nullptr, c) ||
        EC_POINT_point2oct(g, r.get(), POINT_CONVERSION_COMPRESSED, rc, 33, c) != 33) return false;
    if (rc[0] == 3 && !BN_sub(k.get(), n, k.get())) return false;
    Bytes rx(rc + 1, rc + 33);
    const uint256 challenge = Tagged("BIP0340/challenge", {&rx, &qx, &m});
    if (!BN_bin2bn(challenge.begin(), 32, e.get()) || !BN_nnmod(e.get(), e.get(), n, c) ||
        !BN_mod_mul(s.get(), e.get(), d.get(), n, c) || !BN_mod_add(s.get(), s.get(), k.get(), n, c))
        return false;
    memcpy(out, rx.data(), 32);
    return BN_bn2binpad(s.get(), out + 32, 32) == 32;
}
} // namespace dipsign
