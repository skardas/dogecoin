// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see COPYING.
// P-521 adapted from skardas/dogecoin 563896ad2, src/script/pqverify.cpp.
#include "script/dipverify.h"
#include "script/dip_kat.h"
#include "script/shrincs.h"
#include "utilstrencodings.h"
#include "crypto/sha512.h"

#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <oqs/oqs.h>
#include <algorithm>
#include <memory>
#include <stdexcept>

#ifndef OQS_ENABLE_SIG_falcon_padded_1024
#error "The DIP regtest build requires Falcon-padded-1024 in liboqs"
#endif

namespace dip {
namespace {
bool VerifyP521(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig, const uint256& msg)
{
    if (pk.size() != 67 || (pk[0] != 2 && pk[0] != 3) || pk[1] > 1 || sig.size() != 132)
        return false;
    // The field is 2^521 - 1. Exclude its modulus explicitly before
    // passing compressed coordinates to any OpenSSL point decoder.
    if (pk[1] == 1 && std::all_of(pk.begin() + 2, pk.end(), [](unsigned char b) { return b == 0xff; }))
        return false;
    using Key = std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)>;
    using Point = std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;
    using Scalar = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
    using Signature = std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)>;
    Key key(EC_KEY_new_by_curve_name(NID_secp521r1), EC_KEY_free);
    if (!key) throw std::runtime_error("P-521 backend unavailable");
    const EC_GROUP* group = EC_KEY_get0_group(key.get());
    const BIGNUM* order = EC_GROUP_get0_order(group);
    Point point(EC_POINT_new(group), EC_POINT_free);
    Scalar r(BN_bin2bn(sig.data(), 66, nullptr), BN_free);
    Scalar s(BN_bin2bn(sig.data() + 66, 66, nullptr), BN_free);
    Scalar half(BN_new(), BN_free);
    Signature pair(ECDSA_SIG_new(), ECDSA_SIG_free);
    if (!point || !r || !s || !half || !pair || !order || !BN_rshift1(half.get(), order))
        throw std::runtime_error("P-521 verifier initialization failed");
    if (BN_is_zero(r.get()) || BN_cmp(r.get(), order) >= 0 ||
        BN_is_zero(s.get()) || BN_cmp(s.get(), half.get()) > 0)
        return false;

    if (EC_POINT_oct2point(group, point.get(), pk.data(), pk.size(), nullptr) != 1 ||
        EC_POINT_is_at_infinity(group, point.get()) != 0 ||
        EC_POINT_is_on_curve(group, point.get(), nullptr) != 1)
        return false;
    unsigned char compressed[67];
    if (EC_POINT_point2oct(group, point.get(), POINT_CONVERSION_COMPRESSED,
                           compressed, sizeof(compressed), nullptr) != sizeof(compressed))
        throw std::runtime_error("P-521 point serialization failed");
    if (!std::equal(pk.begin(), pk.end(), compressed)) return false;
    if (!EC_KEY_set_public_key(key.get(), point.get()) || !ECDSA_SIG_set0(pair.get(), r.get(), s.get()))
        throw std::runtime_error("P-521 signature setup failed");
    r.release(); // pair now owns both scalars
    s.release();
    unsigned char digest[64];
    CSHA512().Write(msg.begin(), 32).Finalize(digest);
    const int result = ECDSA_do_verify(digest, sizeof(digest), pair.get(), key.get());
    if (result < 0) throw std::runtime_error("P-521 signature backend failure");
    return result == 1;
}

const OQS_SIG* Falcon()
{
    using Handle = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;
    static const Handle falcon(OQS_SIG_new(OQS_SIG_alg_falcon_padded_1024), OQS_SIG_free);
    return falcon.get();
}
} // namespace

bool Verify(int suite, const unsigned char* pk, size_t n, const unsigned char* sig, size_t m, const uint256& hash)
{
    if (!pk || !sig || !m) return false;
    switch (suite) {
    case 4:
        return n == 48 && m == ShrincsSignatureSize(sig[0]) &&
            VerifyShrincs({pk, pk+n}, {sig, sig+m}, hash);
    case 5:
        return n == 67 && m == 132 && VerifyP521({pk, pk+n}, {sig, sig+m}, hash);
    case 6:
        return n == 1793 && m == 1280 && pk[0] == 0x0a && sig[0] == 0x3a &&
            Falcon() && OQS_SIG_verify(Falcon(), hash.begin(), 32, sig, m, pk) == OQS_SUCCESS;
    default:
        return false;
    }
}

// Refuse to open the chain if the configured verifier cannot validate
// independent known answers or accepts malformed encodings.
bool VerifyBackendSelfTest()
{
    if (std::string(OQS_version()) != "0.12.0") return false;
    const auto* f = Falcon();
    if (!f || !f->method_name || std::string(f->method_name) != OQS_SIG_alg_falcon_padded_1024 ||
        f->length_public_key != 1793 || f->length_signature != 1280) return false;
    auto check = [](int suite, const char* pub, const char* signature) {
        const auto pk = ParseHex(pub);
        auto sig = ParseHex(signature);
        if (sig.empty() || !Verify(suite, pk.data(), pk.size(), sig.data(), sig.size(), uint256()) ||
            Verify(suite, pk.data(), pk.size(), sig.data(), sig.size(), uint256S("01")) ||
            Verify(suite, pk.data(), pk.size(), sig.data(), sig.size()-1, uint256())) return false;
        sig.back() ^= 1;
        return !Verify(suite, pk.data(), pk.size(), sig.data(), sig.size(), uint256());
    };
    return check(4, KAT_S_PK, KAT_S_STATEFUL) && check(4, KAT_S_PK, KAT_S_STATELESS) &&
        check(5, KAT_P_PK, KAT_P_SIG) && !VerifyP521(ParseHex(KAT_P_PK), ParseHex(KAT_P_HIGH_S), uint256()) &&
        check(6, KAT_F_PK, KAT_F_SIG);
}
} // namespace dip
