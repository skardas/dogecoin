// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Legacy regtest only. Public descriptors and detached signatures, no PQ
// private keys or stateful counters in the node or RPC traffic.
#include "base58.h"
#include "chainparams.h"
#include "core_io.h"
#include "dogecoin-fees.h"
#include "policy/policy.h"
#include "rpc/server.h"
#include "script/pqverify.h"
#include "script/sigcache.h"
#include "script/shrincs.h"
#include "util.h"
#include "utilmoneystr.h"
#include "txmempool.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "wallet/wallet.h"
#include "wallet/walletdb.h"

#include <algorithm>
#include <set>
#include <univalue.h>

namespace {
using Bytes = std::vector<unsigned char>;

void Require(bool ok, const char* reason)
{
    if (!ok) throw JSONRPCError(RPC_INVALID_PARAMETER, reason);
}

void RequireProfile()
{
    Require(Params().MineBlocksOnDemand() && Params().GetConsensus(0).HasLegacyP2MR(),
            "Requires the legacy P2MR regtest profile");
    if (!pwalletMain) throw JSONRPCError(RPC_WALLET_ERROR, "Wallet unavailable");
}

Bytes ReadHex(const UniValue& value, size_t limit)
{
    Require(value.isStr() && value.get_str().size() <= 2 * limit && IsHex(value.get_str()), "Invalid or oversized hex");
    return ParseHex(value.get_str());
}

// Only called by gated legacy regtest RPCs. No public address assignment.
// The network byte and format version are inside the Base58Check payload.
const Bytes REGTEST_PREFIX{'D', 'M', 'R', 1, 2};

std::string RegtestAddress(const CScript& script)
{
    Require(script.IsLegacyP2MR(), "Invalid legacy template");
    Bytes payload = REGTEST_PREFIX;
    payload.insert(payload.end(), script.begin() + 1, script.begin() + 33);
    return "p2mr1:" + EncodeBase58Check(payload);
}

CScript LegacyScript(const Bytes& root)
{
    CScript script;
    script << root << OP_NOP10 << OP_DROP;
    for (int i = 0; i < 9; ++i) script << OP_2DROP;
    script << OP_DROP << OP_1;
    return script;
}

CScript ParseLegacyTarget(const std::string& text)
{
    if (text.compare(0, 6, "p2mr1:") != 0) {
        const auto raw = ReadHex(UniValue(text), 46);
        return CScript(raw.begin(), raw.end());
    }
    Bytes data;
    Require(text.size() <= 64 && DecodeBase58Check(text.substr(6), data) &&
            data.size() == REGTEST_PREFIX.size() + 32 &&
            std::equal(REGTEST_PREFIX.begin(), REGTEST_PREFIX.end(), data.begin()),
            "Invalid P2MR regtest address or network");
    const auto script = LegacyScript(Bytes(data.begin() + REGTEST_PREFIX.size(), data.end()));
    Require(RegtestAddress(script) == text, "Noncanonical P2MR address");
    return script;
}

struct Signer {
    unsigned char suite;
    Bytes key;
    uint256 commitment;
};

Bytes ReadSignature(const UniValue& value, unsigned char suite, bool allowStateful = false)
{
    const auto sig = ReadHex(value, 5777);
    if (suite == P2MR_SUITE_SHRINCS) {
        if (!allowStateful)
            Require(sig.size() == 5777 && sig.front() == 255, "Only stateless SHRINCS is allowed for this request");
        Require(!sig.empty() && sig.size() == ShrincsSignatureSize(sig.front()), "Invalid SHRINCS signature length");
    } else
        Require((suite == P2MR_SUITE_SECP256K1 && sig.size() == 64) ||
                (suite == P2MR_SUITE_P521 && sig.size() == 132) ||
                (suite == P2MR_SUITE_FALCON && sig.size() == 1280), "Wrong detached signature length");
    return sig;
}

struct Leaf {
    Bytes body;
    std::vector<Signer> keys;
    uint256 hash;
    std::vector<uint256> path;

    bool RequiresPQ() const
    {
        return std::any_of(keys.begin(), keys.end(), [](const Signer& signer) {
            return signer.suite == P2MR_SUITE_SHRINCS || signer.suite == P2MR_SUITE_FALCON;
        });
    }
};

struct Policy {
    std::vector<Leaf> leaves;
    uint256 root;
    uint256 orderedLeaves;
    CScript script;
    UniValue classicalOnlyLeaves{UniValue::VARR};
    UniValue descriptors{UniValue::VARR};

    uint256 Build(size_t lo, size_t hi)
    {
        if (hi - lo == 1) return leaves[lo].hash;
        const size_t mid = lo + (hi - lo + 1) / 2;
        const auto left = Build(lo, mid);
        const auto right = Build(mid, hi);
        for (size_t i = lo; i < hi; ++i) leaves[i].path.push_back(i < mid ? right : left);
        return P2MRBranchHash(left, right);
    }

    Policy(int version, const UniValue& tree)
    {
        Require(version == 1, "Use template version 1");
        Require(tree.isArray() && tree.size() >= 1 && tree.size() <= 16, "Expected 1 to 16 leaves");
        std::set<uint256> seen;
        for (const auto& row : tree.getValues()) {
            Require(row.isArray() && row.size() >= 1 && row.size() <= 4U, "Invalid AND leaf");
            Leaf leaf;
            UniValue encoded(UniValue::VARR);
            leaf.body.push_back(row.size());
            unsigned char previous = 0;
            for (const auto& item : row.getValues()) {
                const auto bytes = ReadHex(item, 1794);
                Require(!bytes.empty(), "Missing suite");
                const auto suite = bytes[0];
                Require(suite > previous, "Duplicate or unsorted suite");
                previous = suite;
                const bool k = suite == P2MR_SUITE_SECP256K1;
                const bool p = suite == P2MR_SUITE_P521;
                const bool f = suite == P2MR_SUITE_FALCON;
                const bool s = suite == P2MR_SUITE_SHRINCS;
                Require((k && bytes.size() == 34) || (p && bytes.size() == 68) ||
                        (f && bytes.size() == 1794) || (s && bytes.size() == 49), "Invalid suite or key size");
                Bytes key(bytes.begin() + 1, bytes.end());
                const auto commitment = P2MRKeyCommitment(suite, key);
                leaf.keys.push_back({suite, key, commitment});
                leaf.body.push_back(suite);
                leaf.body.insert(leaf.body.end(), commitment.begin(), commitment.end());
                encoded.push_back(HexStr(bytes));
            }
            if (!leaf.RequiresPQ()) classicalOnlyLeaves.push_back(int(leaves.size()));
            leaf.hash = LegacyP2MRLeafHash(P2MRLeafHash(leaf.body));
            Require(seen.insert(leaf.hash).second, "Repeated leaf");
            leaves.push_back(leaf);
            descriptors.push_back(encoded);
        }
        // Sorted Merkle branches alone cannot authenticate wallet indices.
        CSHA256 ordered;
        for (const auto& leaf : leaves) ordered.Write(leaf.hash.begin(), 32);
        ordered.Finalize(orderedLeaves.begin());
        root = Build(0, leaves.size());
        Require(!root.IsNull(), "Invalid root");
        script = LegacyScript(Bytes(root.begin(), root.end()));
    }

    // Proof of possession for THIS registration only. Never request a spend
    // digest or reuse the migration proof context.
    uint256 Challenge(const Leaf& leaf, const Signer& key) const
    {
        static const unsigned char tag[] = "DogePQ/LegacyRegistration/v1";
        const auto genesis = Params().GenesisBlock().GetHash();
        uint256 challenge;
        CSHA256().Write(tag, sizeof(tag) - 1).Write(genesis.begin(), 32)
            .Write(script.data(), script.size()).Write(orderedLeaves.begin(), 32)
            .Write(leaf.hash.begin(), 32)
            .Write(key.commitment.begin(), 32).Finalize(challenge.begin());
        return challenge;
    }

    bool RequiresPQ() const { return classicalOnlyLeaves.size() == 0; }

    // A preset describes the complete policy, never just the selected leaf.
    std::string WalletPreset() const
    {
        const auto& keys = leaves.front().keys;
        if (leaves.size() == 1 && keys.size() == 2 && keys[1].suite == P2MR_SUITE_SHRINCS) {
            if (keys[0].suite == P2MR_SUITE_SECP256K1) return "KS";
            if (keys[0].suite == P2MR_SUITE_P521) return "PS";
        }
        return "custom";
    }

    void DescribePolicy(UniValue& result, const char* warningField) const
    {
        result.pushKV("wallet_preset", WalletPreset());
        result.pushKV("requires_pq", RequiresPQ());
        result.pushKV("classical_only_leaves", classicalOnlyLeaves);
        if (!RequiresPQ()) result.pushKV(warningField, "A classical-only path can bypass PQ signatures");
    }

    UniValue Describe() const
    {
        UniValue result(UniValue::VOBJ);
        result.pushKV("scriptPubKey", HexStr(script));
        result.pushKV("version", 1);
        result.pushKV("leaves", descriptors);
        result.pushKV("ordered_leaves_hash", HexStr(orderedLeaves));
        DescribePolicy(result, "warning");
        return result;
    }
};

Policy LoadPolicy(const CScript& script)
{
    const auto item = pwalletMain->legacyP2MRPolicies.find(script);
    Require(item != pwalletMain->legacyP2MRPolicies.end() && pwalletMain->HaveWatchOnly(script),
            "No registered wallet policy for this output");
    UniValue tree;
    Require(tree.read(item->second), "Unreadable wallet policy");
    Policy policy(1, tree);
    Require(script == policy.script, "Wallet policy mismatch");
    return policy;
}

void DescribeFuture(const Policy& policy, UniValue& result);

UniValue LegacyPolicy(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 3)
        throw std::runtime_error("legacyp2mrpolicy version leaves ( proofs )\n"
            "Legacy regtest, version 1 only. Each leaf is an array of hex suite||pubkey, sorted K/P/F/S.\n"
            "Suggested KS: [[50||K,54||S]]. Optional PS: [[52||P,54||S]].\n"
            "wallet_preset identifies an exact single-leaf KS or PS policy, otherwise custom.\n"
            "requires_pq is true only if classical_only_leaves (zero-based indices) is empty.\n"
            "Preview the script and per-key challenges. Supply matching nested signature arrays\n"
            "to register for watch-only monitoring. Back up the wallet and external keys separately.\n"
            "Check minimum_funding and future_sweeps for the cost of each recovery path.\n"
            "No automatic rescan. Use rescan after importing an existing policy.");
    RequireProfile();
    Policy policy(request.params[0].get_int(), request.params[1]);
    const bool save = request.params.size() == 3;
    UniValue challenges(UniValue::VARR);
    if (save) Require(request.params[2].isArray() && request.params[2].size() == policy.leaves.size(), "Missing leaf proofs");
    for (size_t i = 0; i < policy.leaves.size(); ++i) {
        const Leaf& leaf = policy.leaves[i];
        UniValue row(UniValue::VARR);
        if (save) Require(request.params[2][i].isArray() && request.params[2][i].size() == leaf.keys.size(), "Missing key proofs");
        for (size_t j = 0; j < leaf.keys.size(); ++j) {
            const auto& key = leaf.keys[j];
            const auto msg = policy.Challenge(leaf, key);
            row.push_back(HexStr(msg));
            if (!save) continue;
            const auto sig = ReadSignature(request.params[2][i][j], key.suite);
            Require(PQVerifySignature(key.suite, key.key, sig, msg), "Invalid registration proof");
        }
        challenges.push_back(row);
    }
    LOCK2(cs_main, pwalletMain->cs_wallet);
    auto result = policy.Describe();
    DescribeFuture(policy, result);
    const auto& script = policy.script;
    const auto existing = pwalletMain->legacyP2MRPolicies.find(script);
    const bool registered = existing != pwalletMain->legacyP2MRPolicies.end();
    if (registered)
        Require(existing->second == policy.descriptors.write(), "Script already registered with a different leaf order");
    if (save && (!registered || !pwalletMain->HaveWatchOnly(script))) {
        if (!CWalletDB(pwalletMain->strWalletFile).WriteLegacyPolicy(script, policy.descriptors.write()))
            throw JSONRPCError(RPC_WALLET_ERROR, "Could not persist policy and watch record");
        pwalletMain->legacyP2MRPolicies[script] = policy.descriptors.write();
        pwalletMain->mapKeyMetadata[CScriptID(script)] = CKeyMetadata(1);
        pwalletMain->UpdateTimeFirstKey(1);
        if (!pwalletMain->HaveWatchOnly(script) && !pwalletMain->LoadWatchOnly(script))
            throw JSONRPCError(RPC_WALLET_ERROR, "Watch registration failed");
        pwalletMain->MarkDirty();
        pwalletMain->NotifyWatchonlyChanged(true);
    }
    result.pushKV("challenges", challenges);
    result.pushKV("registration_version", 1);
    result.pushKV("registered", pwalletMain->legacyP2MRPolicies.count(script) && pwalletMain->HaveWatchOnly(script));
    const bool active = AllowP2MRFunding(policy.script);
    result.pushKV("active", active);
    if (active && pwalletMain->legacyP2MRPolicies.count(script) && pwalletMain->HaveWatchOnly(script))
        result.pushKV("regtest_address", RegtestAddress(script));
    return result;
}

UniValue ListLegacy(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 0)
        throw std::runtime_error("listlegacyp2mr\nReturn all registered public policies, including hidden branches. Keep private.");
    RequireProfile();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    UniValue result(UniValue::VARR);
    for (const auto& item : pwalletMain->legacyP2MRPolicies) {
        auto policy = LoadPolicy(item.first).Describe();
        const bool active = AllowP2MRFunding(item.first);
        policy.pushKV("active", active);
        if (active) policy.pushKV("regtest_address", RegtestAddress(item.first));
        result.push_back(policy);
    }
    return result;
}

CScript Envelope(const Bytes& payload)
{
    CScript ss;
    const size_t slots = 19;
    Require(payload.size() <= slots * MAX_SCRIPT_ELEMENT_SIZE, "Oversized authorization");
    for (size_t i = 0; i < slots; ++i) {
        const size_t start = i * MAX_SCRIPT_ELEMENT_SIZE;
        if (start >= payload.size()) {
            ss << OP_0;
            continue;
        }
        const Bytes part(payload.begin() + start, payload.begin() + std::min(payload.size(), start + MAX_SCRIPT_ELEMENT_SIZE));
        if (part.size() == 1 && part[0] >= 1 && part[0] <= 16) ss << int64_t(part[0]);
        else if (part.size() == 1 && part[0] == 0x81) ss << OP_1NEGATE;
        else ss << part;
    }
    return ss;
}

// Always budget for stateless recovery. An all-zero last byte needs a
// two-byte push, so the estimate also covers one-byte payload tails.
Bytes StartPayload(const Leaf& leaf)
{
    Bytes payload{static_cast<unsigned char>(leaf.path.size()), P2MR_CONTROL_BYTE};
    for (const auto& node : leaf.path) payload.insert(payload.end(), node.begin(), node.end());
    payload.insert(payload.end(), leaf.body.begin(), leaf.body.end());
    return payload;
}

CScript BudgetScript(const Leaf& leaf)
{
    Bytes payload = StartPayload(leaf);
    for (const auto& signer : leaf.keys) {
        payload.insert(payload.end(), signer.key.begin(), signer.key.end());
        size_t len = 0;
        switch (signer.suite) {
        case P2MR_SUITE_SECP256K1: len = 64; break;
        case P2MR_SUITE_P521: len = 132; break;
        case P2MR_SUITE_FALCON: len = 1280; break;
        case P2MR_SUITE_SHRINCS: len = ShrincsSignatureSize(255); break;
        default: throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown signer");
        }
        const size_t offset = payload.size();
        payload.resize(offset + len);
        if (signer.suite == P2MR_SUITE_SHRINCS) payload[offset] = 255;
    }
    return Envelope(payload);
}

int64_t InputCost(const CScript& script)
{
    CScriptWitness normalized;
    ScriptError err;
    int64_t cost = 0;
    Require(DecodeLegacyP2MR(script, normalized, &err) &&
            GetP2MRInputCost(normalized, cost, &err, true), "Invalid legacy spend cost");
    return cost;
}

CAmount CheckedSum(CAmount a, CAmount b)
{
    Require(MoneyRange(a) && MoneyRange(b) && b <= MAX_MONEY - a, "Amount out of range");
    return a + b;
}

struct FeePolicy {
    const CFeeRate pool = mempool.GetMinFee(GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
    CAmount Minimum(size_t bytes, CAmount dust = 0) const
    {
        return std::max(pool.GetFee(bytes), CheckedSum(minRelayTxFeeRate.GetFee(bytes), dust));
    }
    CAmount Recommended(size_t bytes, CAmount dust = 0) const
    {
        return std::max(Minimum(bytes, dust), CheckedSum(CFeeRate(RECOMMENDED_MIN_TX_FEE).GetFee(bytes), dust));
    }
};

// Model one future sweep to a 46-byte P2MR output. Leave at least the
// soft dust limit after fees. A remote root discloses no leaf information.
CAmount FundingFloor(const Policy* policy, const FeePolicy& rates, UniValue& result)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vout.emplace_back(0, CScript());
    tx.vout[0].scriptPubKey.resize(46);
    CAmount floor = 0;
    UniValue paths(UniValue::VARR);
    for (size_t i = 0; i < (policy ? policy->leaves.size() : 1); ++i) {
        if (policy) tx.vin[0].scriptSig = BudgetScript(policy->leaves[i]);
        else tx.vin[0].scriptSig.resize(9641); // Largest valid v1 envelope.
        const size_t bytes = CTransaction(tx).GetTotalSize();
        const auto fee = std::max<CAmount>(1, rates.Minimum(bytes));
        Require(fee <= maxTxFee, "Future relay fee exceeds wallet limit");
        floor = std::max(floor, CheckedSum(std::max(nDustLimit, nHardDustLimit), fee));
        UniValue path(UniValue::VOBJ);
        if (policy) path.pushKV("leaf_index", int(i));
        path.pushKV("max_bytes", int(bytes));
        path.pushKV("minimum_fee", ValueFromAmount(fee));
        path.pushKV("recommended_fee", ValueFromAmount(rates.Recommended(bytes)));
        paths.push_back(path);
    }
    result.pushKV("future_sweeps", paths);
    result.pushKV("minimum_funding", ValueFromAmount(floor));
    return floor;
}

void DescribeFuture(const Policy& policy, UniValue& result)
{
    FundingFloor(&policy, FeePolicy(), result);
}

// Only a canonical network-checked address can opt into an unknown policy.
// A missing watch record on an existing registration must still fail closed.
CScript PaymentTarget(const std::string& address, bool allowUnknown, bool change,
                      const FeePolicy& rates, CAmount& floor, UniValue& details, bool funding = false)
{
    const bool encoded = address.compare(0, 6, "p2mr1:") == 0;
    const bool raw = address.compare(0, 5, "p2mr:") == 0;
    if (!encoded && !raw) {
        const CBitcoinAddress ordinary(address);
        Require(!change && !allowUnknown && ordinary.IsValid() && ordinary.ToString() == address, "Invalid destination");
        details.pushKV("destination_requires_pq", false);
        details.pushKV("warning", "Destination may be spent without a PQ signature");
        floor = nHardDustLimit;
        return GetScriptForDestination(ordinary.Get());
    }
    if (raw) Require(IsHex(address.substr(5)), "Expected registered script hex");
    const auto script = ParseLegacyTarget(raw ? address.substr(5) : address);
    const bool known = pwalletMain->legacyP2MRPolicies.count(script);
    if (known) {
        const auto policy = LoadPolicy(script);
        Require(!change || policy.RequiresPQ(), "Change must require PQ on every path");
        details.pushKV("destination_requires_pq", policy.RequiresPQ());
        if (!funding && !policy.RequiresPQ()) details.pushKV("warning", "Destination may be spent without a PQ signature");
        floor = FundingFloor(&policy, rates, details);
    } else {
        Require(encoded && allowUnknown && !change, "No registered wallet policy for this output");
        details.pushKV("destination_requires_pq", UniValue());
        details.pushKV("warning", "Unknown recipient policy. Key control and PQ protection are unverified");
        floor = FundingFloor(nullptr, rates, details);
    }
    Require(script.IsLegacyP2MR() && AllowP2MRFunding(script), "Inactive legacy P2MR funding or invalid root");
    details.pushKV("policy_known", known);
    return script;
}

UniValue FundLegacy(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 2 || request.params.size() > 4)
        throw std::runtime_error("fundlegacyp2mr scriptPubKey amount ( allow_unknown change_address )\n"
            "Use registered script hex or a checksummed regtest address. Explicit true permits an unknown address.\n"
            "Optional change must be registered and require PQ on every path. Otherwise change stays ordinary.\n"
            "Returns a signed transaction without broadcasting. Check minimum_funding and future_sweeps.");
    RequireProfile();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    Require(request.params[0].isStr(), "Expected a script or regtest address");
    const auto& target = request.params[0].get_str();
    const FeePolicy rates;
    UniValue result(UniValue::VOBJ);
    CAmount floor;
    const auto script = PaymentTarget(target.compare(0, 6, "p2mr1:") == 0 ? target : "p2mr:" + target,
                                      request.params.size() >= 3 && request.params[2].get_bool(), false, rates, floor, result, true);
    if (pwalletMain->legacyP2MRPolicies.count(script)) {
        const auto policy = LoadPolicy(script);
        result.pushKVs(policy.Describe());
    } else {
        result.pushKV("scriptPubKey", HexStr(script));
        result.pushKV("requires_pq", UniValue());
    }
    EnsureWalletIsUnlocked();
    const CAmount amount = AmountFromValue(request.params[1]);
    Require(amount > 0, "Funding amount must be positive");
    Require(amount >= floor, "Below minimum funding for a future spend");
    CScript changeScript;
    CAmount changeFloor = 0;
    UniValue changeInfo(UniValue::VOBJ);
    if (request.params.size() == 4) {
        changeScript = PaymentTarget(request.params[3].get_str(), false, true, rates, changeFloor, changeInfo);
    }
    const CTxOut changeRequest(changeFloor, changeScript);
    CWalletTx tx;
    CReserveKey change(pwalletMain);
    CAmount fee = 0;
    int position = -1;
    std::string reason;
    if (!pwalletMain->CreateTransaction({CRecipient{script, amount, false}}, tx, change, fee, position, reason,
                                         nullptr, true, changeScript.empty() ? nullptr : &changeRequest))
        throw JSONRPCError(RPC_WALLET_ERROR, reason);
    Require(fee <= maxTxFee, "Funding fee exceeds wallet limit");
    Require(fee >= rates.Minimum(tx.tx->GetTotalSize(), GetDogecoinDustFee(tx.tx->vout, nDustLimit)),
            "Funding fee below relay minimum");
    if (position != -1) {
        const auto& out = tx.tx->vout.at(position);
        result.pushKV("change_vout", position);
        result.pushKV("change_amount", ValueFromAmount(out.nValue));
        if (changeScript.empty()) {
            change.KeepKey();
            result.pushKV("change_warning", "Change remains in the ordinary wallet without P2MR protection");
        } else {
            Require(out.scriptPubKey == changeScript && out.nValue >= changeFloor, "Below minimum PQ change");
            result.pushKV("change_policy", changeInfo);
        }
    }
    result.pushKV("hex", EncodeHexTx(*tx.tx));
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("vout", position == 0 ? 1 : 0);
    return result;
}

struct Selection {
    Policy policy;
    int index;
};

// Both payment RPCs use exactly the same signing and verification path.
UniValue BuildPayment(const UniValue& inputs, const UniValue& payments, CAmount fee,
                      const std::string& change, const UniValue& signatures, bool sweep)
{
    RequireProfile();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    Require(inputs.isArray() && inputs.size() && inputs.size() <= 100, "Expected 1 to 100 inputs");
    Require(payments.isArray() && payments.size() && payments.size() <= 100, "Expected 1 to 100 payments");
    const bool finalize = !signatures.isNull();
    if (finalize) Require(signatures.isArray() && signatures.size() == inputs.size(), "Expected one signature array per input");
    const FeePolicy rates;
    const auto state = GetLegacyP2MRState(chainActive.Tip(), Params().GetConsensus(chainActive.Height() + 1));
    CMutableTransaction tx;
    std::vector<CTxOut> prevouts;
    std::vector<Selection> selected;
    std::set<COutPoint> seen;
    CAmount total = 0;
    int64_t budget = 0;
    for (const auto& row : inputs.getValues()) {
        Require(row.isArray() && row.size() == 3, "Expected [txid,vout,leaf]");
        const uint256 txid = ParseHashV(row[0], "txid");
        const int index = row[1].get_int();
        const int chosen = row[2].get_int();
        Require(index >= 0 && !pwalletMain->IsLockedCoin(txid, index), "Invalid or locked input");
        Require(seen.emplace(txid, index).second, "Duplicate input");
        CCoins coins;
        Require(pcoinsTip->GetCoins(txid, coins), "Unknown or unconfirmed input");
        {
            LOCK(mempool.cs);
            mempool.pruneSpent(txid, coins);
        }
        Require(coins.IsAvailable(index) && !coins.IsCoinBase(), "Unavailable or coinbase input");
        const CTxOut& prev = coins.vout[index];
        auto policy = LoadPolicy(prev.scriptPubKey);
        Require(state.status == "active" && int(coins.nHeight) >= state.height, "Unprotected input");
        Require(chosen >= 0 && size_t(chosen) < policy.leaves.size(), "Unknown leaf");
        total = CheckedSum(total, prev.nValue);
        tx.vin.emplace_back(COutPoint(txid, index), BudgetScript(policy.leaves[chosen]));
        Require(AddP2MRCost(budget, InputCost(tx.vin.back().scriptSig), MAX_P2MR_TX_COST), "P2MR transaction cost limit");
        prevouts.push_back(prev);
        selected.push_back({std::move(policy), chosen});
    }

    Require(fee > 0 && fee < total && fee <= maxTxFee, "Invalid or excessive fee");
    CAmount left = total - fee;
    UniValue result(UniValue::VOBJ), outputs(UniValue::VARR);
    auto addOutput = [&](const std::string& address, CAmount value, bool allowUnknown, bool isChange) {
        Require(value > 0 && value <= left, "Invalid or insufficient payment amount");
        UniValue info(UniValue::VOBJ);
        CAmount floor;
        const CScript output = PaymentTarget(address, allowUnknown, isChange, rates, floor, info);
        Require(value >= floor, isChange ? "Below minimum PQ change" : "Dust destination or below minimum funding");
        tx.vout.emplace_back(value, output);
        left -= value;
        info.pushKV("amount", ValueFromAmount(value));
        if (sweep) result.pushKVs(info);
        else {
            info.pushKV("scriptPubKey", HexStr(output));
            info.pushKV("change", isChange);
            outputs.push_back(info);
        }
    };
    for (const auto& row : payments.getValues()) {
        Require(row.isArray() && (row.size() == 2 || row.size() == 3), "Expected [address,amount,allow_unknown?]");
        addOutput(row[0].get_str(), sweep ? left : AmountFromValue(row[1]), row.size() == 3 && row[2].get_bool(), false);
    }
    if (left) {
        Require(!change.empty(), "Specify registered PQ change for the remaining amount");
        result.pushKV("change_vout", int(tx.vout.size()));
        result.pushKV("change_amount", ValueFromAmount(left));
        addOutput(change, left, false, true);
    } else Require(change.empty(), "No remaining amount for change");
    if (!sweep) result.pushKV("outputs", outputs);

    const CTransaction estimate(tx);
    const size_t bytes = estimate.GetTotalSize();
    Require(bytes * WITNESS_SCALE_FACTOR < MAX_STANDARD_TX_WEIGHT, "Transaction too large");
    const CAmount dust = GetDogecoinDustFee(tx.vout, nDustLimit);
    const CAmount minimum = rates.Minimum(bytes, dust);
    const CAmount recommended = rates.Recommended(bytes, dust);
    if (fee < minimum)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Fee below relay minimum of %s DOGE for %u bytes", FormatMoney(minimum), bytes));
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("max_bytes", int(bytes));
    result.pushKV("max_p2mrcost", budget);
    result.pushKV("minimum_fee", ValueFromAmount(minimum));
    result.pushKV("recommended_fee", ValueFromAmount(recommended));
    if (fee < recommended) result.pushKV("fee_warning", "Fee below recommended rate. Confirmation may be delayed");
    for (auto& in : tx.vin) in.scriptSig.clear();
    const CTransaction unsignedTx(tx);
    PrecomputedTransactionData data(unsignedTx);
    data.InitP2MR(unsignedTx, prevouts, Params().GenesisBlock().GetHash());
    UniValue records(UniValue::VARR);
    for (size_t i = 0; i < selected.size(); ++i) {
        const auto& policy = selected[i].policy;
        const auto& leaf = policy.leaves[selected[i].index];
        TransactionSignatureChecker checker(&unsignedTx, i, prevouts[i].nValue, data);
        uint256 digest;
        Require(checker.ComputeP2MRSpendDigest(policy.root, leaf.hash, digest), "Cannot compute digest");
        digest = LegacyP2MRSpendHash(digest);
        UniValue record(UniValue::VOBJ), messages(UniValue::VARR);
        record.pushKV("prevscript", HexStr(prevouts[i].scriptPubKey));
        record.pushKV("input", ValueFromAmount(prevouts[i].nValue));
        policy.DescribePolicy(record, "input_warning");
        record.pushKV("leaf_index", selected[i].index);
        record.pushKV("leaf_hash", HexStr(leaf.hash));
        record.pushKV("leaf_requires_pq", leaf.RequiresPQ());
        const bool hasS = leaf.keys.back().suite == P2MR_SUITE_SHRINCS;
        const bool allowStateful = hasS && GetBoolArg("-legacyp2mrstateful", true);
        record.pushKV("shrincs_stateful_allowed", allowStateful);
        record.pushKV("shrincs_policy", std::string(!hasS ? "none" :
            (allowStateful ? "prefer_stateful_if_safe" : "stateless")));
        if (finalize) Require(signatures[i].isArray() && signatures[i].size() == leaf.keys.size(), "Wrong signature count");
        auto payload = StartPayload(leaf);
        const char* mode = "none";
        for (size_t j = 0; j < leaf.keys.size(); ++j) {
            const auto& key = leaf.keys[j];
            messages.push_back(HexStr(P2MRSignMessage(key.suite, key.commitment, digest)));
            if (!finalize) continue;
            const auto sig = ReadSignature(signatures[i][j], key.suite, allowStateful);
            if (key.suite == P2MR_SUITE_SHRINCS) mode = sig.front() == 255 ? "stateless" : "stateful";
            payload.insert(payload.end(), key.key.begin(), key.key.end());
            payload.insert(payload.end(), sig.begin(), sig.end());
        }
        record.pushKV("messages", messages);
        if (finalize) {
            tx.vin[i].scriptSig = Envelope(payload);
            record.pushKV("shrincs_mode", std::string(mode));
        }
        if (sweep) result.pushKVs(record);
        else records.push_back(record);
    }
    if (!sweep) result.pushKV("inputs", records);
    if (finalize) {
        const CTransaction signedTx(tx);
        std::string reason;
        Require(signedTx.GetTotalSize() <= bytes && IsStandardTx(signedTx, reason, false, true), "Nonstandard legacy transaction");
        int64_t cost = 0;
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            CachingTransactionSignatureChecker verifier(&signedTx, i, prevouts[i].nValue, false, data, true);
            CScriptWitness empty;
            ScriptError err;
            Require(VerifyScript(tx.vin[i].scriptSig, prevouts[i].scriptPubKey, &empty, SCRIPT_VERIFY_LEGACY_P2MR, verifier, &err),
                    "Invalid legacy authorization");
            Require(AddP2MRCost(cost, InputCost(tx.vin[i].scriptSig), MAX_P2MR_TX_COST), "P2MR transaction cost limit");
        }
        result.pushKV("p2mrcost", cost);
        result.pushKV("signed_bytes", int(signedTx.GetTotalSize()));
        Require(fee >= GetDogecoinMinRelayFee(signedTx, signedTx.GetTotalSize(), false), "Fee below relay minimum");
    }
    result.pushKV("complete", finalize);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    return result;
}

UniValue SpendLegacy(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    if (request.fHelp || p.size() < 5 || p.size() > 6)
        throw std::runtime_error("spendlegacyp2mr txid vout leaf address fee ( signatures )\n"
            "Sweep a confirmed input to an ordinary address or registered P2MR address or p2mr:script.\n"
            "Leaf indices start at zero. Preview the fee bounds and signing messages first.\n"
            "Supply a flat array of signatures in suite order. Never broadcasts.\n"
            "Check input_warning, requires_pq, leaf_requires_pq and destination_requires_pq separately.\n"
            "Only the signer can establish counter freshness. Use stateless on recovery or uncertainty.");
    UniValue inputs(UniValue::VARR), payments(UniValue::VARR), in(UniValue::VARR), out(UniValue::VARR), sigs;
    for (unsigned i = 0; i < 3; ++i) in.push_back(p[i]);
    inputs.push_back(in);
    out.push_back(p[3]);
    out.push_back(UniValue());
    payments.push_back(out);
    if (p.size() == 6) {
        sigs.setArray();
        sigs.push_back(p[5]);
    }
    return BuildPayment(inputs, payments, AmountFromValue(p[4]), "", sigs, true);
}

UniValue PayLegacy(const JSONRPCRequest& request)
{
    const auto& p = request.params;
    if (request.fHelp || p.size() < 4 || p.size() > 5)
        throw std::runtime_error("paylegacyp2mr inputs payments fee change_address ( signatures )\n"
            "Inputs are [txid,vout,leaf] rows. Payments are [address,amount] rows.\n"
            "Append true to a payment row only to accept an unverified p2mr1: recipient.\n"
            "Use a registered PQ-only change address or an empty string for exact payments.\n"
            "Preview first. Verify each input, change and fee independently before signing.\n"
            "Supply one signature array per input, in suite order. Never broadcasts.");
    return BuildPayment(p[0], p[1], AmountFromValue(p[2]), p[3].get_str(), p.size() == 5 ? p[4] : UniValue(), false);
}
} // namespace

void RegisterLegacyWalletRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[] = {
        {"wallet", "legacyp2mrpolicy", &LegacyPolicy, false, {"version","leaves","proofs"}},
        {"wallet", "listlegacyp2mr", &ListLegacy, false, {}},
        {"wallet", "fundlegacyp2mr", &FundLegacy, false, {"scriptPubKey","amount","allow_unknown","change_address"}},
        {"wallet", "paylegacyp2mr", &PayLegacy, false, {"inputs","payments","fee","change_address","signatures"}},
        {"wallet", "spendlegacyp2mr", &SpendLegacy, false, {"txid","vout","leaf","address","fee","signatures"}},
    };
    for (const auto& cmd : commands) table.appendCommand(cmd.name, &cmd);
}
