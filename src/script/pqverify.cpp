// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/pqverify.h"
#include "script/pq_kat.h"
#include "script/shrincs_vectors.h"
#include "utilstrencodings.h"
#include "script/shrincs.h"
#include "script/interpreter.h"
#include "pubkey.h"

#include <exception>

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include "crypto/sha512.h"
#include <algorithm>
#include <memory>
#include <stdexcept>
#endif

namespace {

#ifdef ENABLE_LIBOQS
// Test-only P-521 backend. No DER parser, implicit curve or selectable hash.
// Canonical SEC1 encoding and low-S are part of the extended legacy rules.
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

// Construct once in the startup known-answer checks. Both signature
// descriptors are immutable and OQS_SIG_verify accepts a const descriptor.
const OQS_SIG* Backend(unsigned char suite)
{
    using Handle = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;
    if (suite == P2MR_SUITE_FALCON) {
        static const Handle falcon(OQS_SIG_new(OQS_SIG_alg_falcon_padded_1024), OQS_SIG_free);
        return falcon.get();
    }
    if (suite == P2MR_SUITE_SLHDSA) {
        static const Handle sphincs(OQS_SIG_new(OQS_SIG_alg_sphincs_sha2_128s_simple), OQS_SIG_free);
        return sphincs.get();
    }
    return nullptr;
}

bool VerifyOQS(unsigned char suite, const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig, const uint256& msg)
{
    const OQS_SIG* s = Backend(suite);
    if (!s) throw std::runtime_error("P2MR verifier unavailable");
    return pk.size() == s->length_public_key && sig.size() == s->length_signature &&
           OQS_SIG_verify(s, msg.begin(), 32, sig.data(), sig.size(), pk.data()) == OQS_SUCCESS;
}
#endif

} // namespace

bool PQSuiteAvailable(unsigned char suite)
{
    switch (suite) {
    case P2MR_SUITE_SHRINCS:
    case P2MR_SUITE_SECP256K1: return true;
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_P521: return true;
    case P2MR_SUITE_FALCON:
    case P2MR_SUITE_SLHDSA: return Backend(suite) != nullptr;
#endif
    default: return false;
    }
}

bool PQVerifySignature(unsigned char suite, const std::vector<unsigned char>& pubkey,
                       const std::vector<unsigned char>& sig, const uint256& msg)
{
    switch (suite) {
    case P2MR_SUITE_SHRINCS: return VerifyShrincs(pubkey, sig, msg);
    case P2MR_SUITE_SECP256K1: {
        // K: same curve as legacy outputs; a hedge against PQ-scheme failure only.
        if (pubkey.size() != 33 || (pubkey[0] != 2 && pubkey[0] != 3) || sig.size() != 64)
            return false;
        return CPubKey(pubkey.begin(), pubkey.end()).VerifyCompactStrict(msg, sig);
    }
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_P521: return VerifyP521(pubkey, sig, msg);
    case P2MR_SUITE_FALCON:
    case P2MR_SUITE_SLHDSA: return VerifyOQS(suite, pubkey, sig, msg);
#endif
    default: return false;
    }
}

bool VerifyShrincsPoP(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig,
                      const uint256& migrationDigest)
{
    if (pk.size() != 48 || sig.size() != 5777 || sig.front() != 255) return false;
    static const unsigned char tag[] = "DogePoP/Destination/v1";
    const unsigned char suite = P2MR_SUITE_SHRINCS;
    const uint256 commitment = P2MRKeyCommitment(suite, pk);
    uint256 msg;
    CSHA256().Write(tag, sizeof(tag)-1).Write(migrationDigest.begin(), 32)
             .Write(&suite, 1).Write(commitment.begin(), 32).Finalize(msg.begin());
    return VerifyShrincs(pk, sig, msg, ShrincsPurpose::MigrationPoP);
}

bool CheckP2MRBackends(bool legacy)
try {
#ifndef ENABLE_LIBOQS
    return false;
#else
    if (std::string(OQS_version()) != "0.12.0") return false;
    // Reject a misconfigured backend before opening a legacy chain. Never
    // silently substitute a variable-length Falcon or another parameter set.
    if (legacy) {
        const auto* f = Backend(P2MR_SUITE_FALCON);
        if (!f || !f->method_name || std::string(f->method_name) != OQS_SIG_alg_falcon_padded_1024 ||
            f->length_public_key != 1793 || f->length_signature != 1280) return false;
    }
    auto check = [](unsigned char suite, const char* key, const char* signature) {
        const auto pk = ParseHex(key);
        const auto sig = ParseHex(signature);
        return PQSuiteAvailable(suite) &&
               PQVerifySignature(suite, pk, sig, uint256()) &&
               !PQVerifySignature(suite, pk, sig, uint256S("01"));
    };
    if (!check(P2MR_SUITE_SECP256K1, KAT_K_PK, KAT_K_SIG) ||
        (legacy && (!check(P2MR_SUITE_P521, KAT_P_PK, KAT_P_SIG) ||
                    PQVerifySignature(P2MR_SUITE_P521, ParseHex(KAT_P_PK), ParseHex(KAT_P_HIGH_S), uint256()))) ||
        !check(P2MR_SUITE_FALCON, KAT_F_PK, KAT_F_SIG) ||
        // H is a witness-only suite. It cannot authorize a legacy leaf.
        (!legacy && !check(P2MR_SUITE_SLHDSA, KAT_H_PK, KAT_H_SIG))) return false;
    if (legacy) {
        // A backend can accept the positive and wrong-message vectors while
        // silently normalizing non-canonical signatures. Check the negative
        // encodings before opening a legacy chain, including Falcon padding.
        if (PQVerifySignature(P2MR_SUITE_SECP256K1, ParseHex(KAT_K_PK), ParseHex(KAT_K_HIGH_S), uint256()))
            return false;
        auto padded = ParseHex(KAT_F_SIG);
        if (padded.size() != 1280 || padded.back() != 0) return false;
        auto wrongHeader = padded;
        wrongHeader.front() ^= 1;
        if (PQVerifySignature(P2MR_SUITE_FALCON, ParseHex(KAT_F_PK), wrongHeader, uint256()))
            return false;
        padded.back() = 1;
        if (PQVerifySignature(P2MR_SUITE_FALCON, ParseHex(KAT_F_PK), padded, uint256()))
            return false;
    }
    for (const char* sig : SHRINCS_SIGS)
        if (!check(P2MR_SUITE_SHRINCS, SHRINCS_PK, sig)) return false;
    return true;
#endif
} catch (const std::exception&) {
    // Propagate failure via the same startup error as a failed known answer.
    return false;
}
