// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include "script_error.h"
#include "primitives/transaction.h"
#include "crypto/sha256.h"

#include <vector>
#include <stdint.h>
#include <string>

class CPubKey;
class CScript;
class CTransaction;
class uint256;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,
};

/** Script verification flags */
enum
{
    SCRIPT_VERIFY_NONE      = 0,

    // Evaluate P2SH subscripts (softfork safe, BIP16).
    SCRIPT_VERIFY_P2SH      = (1U << 0),

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (softfork safe, but not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC = (1U << 1),

    // Passing a non-strict-DER signature to a checksig operation causes script failure (softfork safe, BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG    = (1U << 2),

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (softfork safe, BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S     = (1U << 3),

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (softfork safe, BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY = (1U << 4),

    // Using a non-push operator in the scriptSig causes script failure (softfork safe, BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY = (1U << 5),

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    // (softfork safe)
    SCRIPT_VERIFY_MINIMALDATA = (1U << 6),

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS  = (1U << 7),

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (softfork safe, BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH or WITNESS.
    SCRIPT_VERIFY_CLEANSTACK = (1U << 8),

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY = (1U << 9),

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY = (1U << 10),

    // Support segregated witness
    //
    SCRIPT_VERIFY_WITNESS = (1U << 11),

    // Making v1-v16 witness program non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = (1U << 12),

    // Segwit script only: Require the argument of OP_IF/NOTIF to be exactly 0x01 or empty vector
    //
    SCRIPT_VERIFY_MINIMALIF = (1U << 13),

    // Signature(s) must be empty vector if an CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL = (1U << 14),

    // Public keys in segregated witness scripts must be compressed
    //
    SCRIPT_VERIFY_WITNESS_PUBKEYTYPE = (1U << 15),

    // PQ prototype: enforce Dogecoin P2MR rules (witness v2, 32-byte program)
    // as specified in the DogePQ DIP, sections 3.3 and 3.4.
    SCRIPT_VERIFY_P2MR = (1U << 16),
    SCRIPT_VERIFY_LEGACY_P2MR = (1U << 18),
    // Stage 1 consensus scope. Keep the existing global relay flag separate.
    SCRIPT_VERIFY_WITNESS_NULLDUMMY = (1U << 17),
};

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, unsigned int flags, ScriptError* serror);

struct PrecomputedTransactionData
{
    uint256 hashPrevouts, hashSequence, hashOutputs;

    // PQ prototype: SHA256 midstate of T("DogePQ/Spend/v1", base || ...) after
    // absorbing the tagged prefix and the full transaction base (DIP 3.4), so
    // per-input digests cost O(1) instead of O(tx size).
    bool fP2MRReady;
    CSHA256 p2mrBaseHasher;

    PrecomputedTransactionData(const CTransaction& tx);
    void InitP2MR(const CTransaction& tx, const std::vector<CTxOut>& vSpentOutputs, const uint256& hashGenesis);
};

/** PQ prototype constants (private test fixtures, DIP section 3.3). */
static const unsigned char P2MR_SUITE_SECP256K1 = 0x50; //!< K: ECDSA secp256k1, 64-byte compact r||s, low-S, signs SpendMsg directly
static const unsigned char P2MR_SUITE_P521 = 0x52; //!< P: legacy v1 only, SHA512(M_i), 66-byte r and s
static const int64_t P2MR_P521_UNITS = 2650; //!< 53 x K. Bound into the legacy datadir marker.
static const unsigned char P2MR_SUITE_FALCON = 0x53;  //!< F: Falcon-padded-1024
static const unsigned char P2MR_SUITE_SHRINCS = 0x54; //!< S: SHRINCS v0.2.0, pinned regtest profile
static const unsigned char P2MR_SUITE_SLHDSA = 0x55;  //!< H: SPHINCS+-SHA2-128s-simple, regtest stand-in for a hash-based suite
static const unsigned char P2MR_LEAF_VERSION = 0xd0;
static const unsigned char P2MR_CONTROL_BYTE = 0xd1;
static const unsigned int P2MR_MAX_DEPTH = 8;
// Validates all structural fields without hashing or invoking a backend.
// The normalized stack is an internal container only, never a wire witness.
bool DecodeLegacyP2MR(const CScript& scriptSig, CScriptWitness& decoded, ScriptError* serror);
bool GetP2MRInputCost(const CScriptWitness& witness, int64_t& cost, ScriptError* serror, bool legacyProfile = false);

enum SigVersion
{
    SIGVERSION_BASE = 0,
    SIGVERSION_WITNESS_V0 = 1,
};

/** PQ prototype P2MR helpers (exposed for tests and wallets). */
uint256 P2MRKeyCommitment(unsigned char suite, const std::vector<unsigned char>& pubkey);
uint256 P2MRLeafHash(const std::vector<unsigned char>& body);
uint256 LegacyP2MRLeafHash(const uint256& inner);
uint256 LegacyP2MRSpendHash(const uint256& digest);
uint256 P2MRBranchHash(const uint256& a, const uint256& b);
uint256 P2MRSignMessage(unsigned char suite, const uint256& keyCommitment, const uint256& spendDigest);

uint256 SignatureHash(const CScript &scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = NULL);

class BaseSignatureChecker
{
public:
    virtual bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    /** PQ prototype: compute D = T("DogePQ/Spend/v1", base || index || root || L || 0x01). */
    virtual bool ComputeP2MRSpendDigest(const uint256& root, const uint256& leaf, uint256& digestOut) const
    {
        return false;
    }

    /** PQ prototype: verify one suite signature over the 32-byte SpendMsg. */
    virtual bool CheckP2MRSignature(unsigned char suite, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& sig, const uint256& msg) const
    {
        return false;
    }

    virtual ~BaseSignatureChecker() {}
};

class TransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const CTransaction* txTo;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData* txdata;

protected:
    virtual bool VerifySignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;

public:
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(NULL) {}
    TransactionSignatureChecker(const CTransaction* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn) : txTo(txToIn), nIn(nInIn), amount(amountIn), txdata(&txdataIn) {}
    bool CheckSig(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const;
    bool CheckLockTime(const CScriptNum& nLockTime) const;
    bool CheckSequence(const CScriptNum& nSequence) const;
    bool ComputeP2MRSpendDigest(const uint256& root, const uint256& leaf, uint256& digestOut) const;
};

class MutableTransactionSignatureChecker : public TransactionSignatureChecker
{
private:
    const CTransaction txTo;

public:
    MutableTransactionSignatureChecker(const CMutableTransaction* txToIn, unsigned int nInIn, const CAmount& amount) : TransactionSignatureChecker(&txTo, nInIn, amount), txTo(*txToIn) {}
};

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, unsigned int flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = NULL);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags, const BaseSignatureChecker& checker, ScriptError* serror = NULL);

size_t CountWitnessSigOps(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, unsigned int flags);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
