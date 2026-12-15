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
    auto result = policy.Describe();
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

UniValue FundLegacy(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 2)
        throw std::runtime_error("fundlegacyp2mr scriptPubKey amount\nCreate signed wallet funding for a registered active policy. Does not broadcast.\n"
            "Use script hex or the registered p2mr1: regtest address. Only the requested output goes to the registered policy. change_vout and change_amount, if present, remain ordinary wallet funds.");
    RequireProfile();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    Require(request.params[0].isStr(), "Expected a script or regtest address");
    const CScript script = ParseLegacyTarget(request.params[0].get_str());
    const auto policy = LoadPolicy(script);
    Require(AllowP2MRFunding(script), "Inactive legacy P2MR funding");
    EnsureWalletIsUnlocked();
    const CAmount amount = AmountFromValue(request.params[1]);
    Require(amount > 0, "Funding amount must be positive");
    CWalletTx tx;
    CReserveKey change(pwalletMain);
    CAmount fee = 0;
    int position = -1;
    std::string reason;
    if (!pwalletMain->CreateTransaction({CRecipient{script, amount, false}}, tx, change, fee, position, reason))
        throw JSONRPCError(RPC_WALLET_ERROR, reason);
    Require(fee <= maxTxFee, "Funding fee exceeds wallet limit");
    if (position != -1) change.KeepKey();
    auto result = policy.Describe();
    result.pushKV("hex", EncodeHexTx(*tx.tx));
    result.pushKV("fee", ValueFromAmount(fee));
    result.pushKV("vout", position == 0 ? 1 : 0);
    // A partial transfer does not migrate the change. Keep policy warnings
    // separate so a classical fallback cannot be hidden by a change warning.
    if (position != -1) {
        result.pushKV("change_vout", position);
        result.pushKV("change_amount", ValueFromAmount(tx.tx->vout.at(position).nValue));
        result.pushKV("change_warning", "Change remains in the ordinary wallet without P2MR protection");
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

UniValue SpendLegacy(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 5 || request.params.size() > 6)
        throw std::runtime_error("spendlegacyp2mr txid vout leaf address fee ( signatures )\n"
            "Sweep one confirmed input to an address, p2mr1: regtest address or p2mr:<registered script hex>. Leaf index is zero-based.\n"
            "Supply a flat array of detached signatures in suite order to verify and finalize. Does not broadcast.\n"
            "shrincs_policy: none, stateless, or prefer_stateful_if_safe (default for S).\n"
            "Only the external signer can validate counter freshness. Use stateless on recovery or uncertainty.\n"
            "Check requires_pq and input_warning for the entire input tree, even if leaf_requires_pq is true.\n"
            "Check destination_requires_pq and warning separately for the output.\n"
            "Preview returns shrincs_stateful_allowed. Finalization reports shrincs_mode and p2mrcost.");
    RequireProfile();
    LOCK2(cs_main, pwalletMain->cs_wallet);
    const uint256 txid = ParseHashV(request.params[0], "txid");
    const int index = request.params[1].get_int();
    const int chosen = request.params[2].get_int();
    Require(index >= 0 && !pwalletMain->IsLockedCoin(txid, index), "Invalid or locked input");
    CCoins coins;
    Require(pcoinsTip->GetCoins(txid, coins), "Unknown or unconfirmed input");
    {
        LOCK(mempool.cs);
        mempool.pruneSpent(txid, coins);
    }
    Require(coins.IsAvailable(index) && !coins.IsCoinBase(), "Unavailable or coinbase input");
    const CTxOut& prev = coins.vout[index];
    const auto policy = LoadPolicy(prev.scriptPubKey);
    const auto state = GetLegacyP2MRState(chainActive.Tip(), Params().GetConsensus(chainActive.Height() + 1));
    Require(state.status == "active" && int(coins.nHeight) >= state.height, "Unprotected input");
    Require(chosen >= 0 && size_t(chosen) < policy.leaves.size(), "Unknown leaf");
    const auto& leaf = policy.leaves[chosen];
    const std::string destination = request.params[3].get_str();
    CScript output;
    bool destinationPQ = false;
    if (destination.compare(0, 5, "p2mr:") == 0 || destination.compare(0, 6, "p2mr1:") == 0) {
        if (destination.compare(0, 5, "p2mr:") == 0) {
            const auto raw = ReadHex(UniValue(destination.substr(5)), 46);
            output.assign(raw.begin(), raw.end());
        } else {
            output = ParseLegacyTarget(destination);
        }
        destinationPQ = LoadPolicy(output).RequiresPQ();
        Require(AllowP2MRFunding(output), "Inactive legacy P2MR funding");
    } else {
        const CBitcoinAddress address(destination);
        Require(address.IsValid() && address.ToString() == destination, "Invalid destination");
        output = GetScriptForDestination(address.Get());
    }
    const CAmount fee = AmountFromValue(request.params[4]);
    Require(fee > 0 && fee < prev.nValue && fee <= maxTxFee, "Invalid or excessive fee");
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(txid, index));
    tx.vout.emplace_back(prev.nValue - fee, output);
    Require(!tx.vout[0].IsDust(nHardDustLimit), "Dust destination");
    const CTransaction unsignedTx(tx);
    PrecomputedTransactionData data(unsignedTx);
    data.InitP2MR(unsignedTx, {prev}, Params().GenesisBlock().GetHash());
    TransactionSignatureChecker checker(&unsignedTx, 0, prev.nValue, data);
    uint256 digest;
    Require(checker.ComputeP2MRSpendDigest(policy.root, leaf.hash, digest), "Cannot compute digest");
    digest = LegacyP2MRSpendHash(digest);
    UniValue result(UniValue::VOBJ), messages(UniValue::VARR);
    result.pushKV("destination_requires_pq", destinationPQ);
    if (!destinationPQ) result.pushKV("warning", "Destination may be spent without a PQ signature");
    result.pushKV("prevscript", HexStr(prev.scriptPubKey));
    result.pushKV("input", ValueFromAmount(prev.nValue));
    result.pushKV("amount", ValueFromAmount(tx.vout[0].nValue));
    result.pushKV("fee", ValueFromAmount(fee));
    policy.DescribePolicy(result, "input_warning");
    result.pushKV("leaf_index", chosen);
    result.pushKV("leaf_hash", HexStr(leaf.hash));
    result.pushKV("leaf_requires_pq", leaf.RequiresPQ());
    // Wallet acceptance only. Never derive signing state from chain or wallet data.
    const bool hasShrincs = std::any_of(leaf.keys.begin(), leaf.keys.end(),
        [](const Signer& key) { return key.suite == P2MR_SUITE_SHRINCS; });
    const bool allowStateful = hasShrincs && GetBoolArg("-legacyp2mrstateful", true);
    result.pushKV("shrincs_stateful_allowed", allowStateful);
    result.pushKV("shrincs_policy", std::string(!hasShrincs ? "none" :
        (allowStateful ? "prefer_stateful_if_safe" : "stateless")));
    const char* mode = "none";
    const bool finalize = request.params.size() == 6;
    if (finalize) Require(request.params[5].isArray() && request.params[5].size() == leaf.keys.size(), "Wrong signature count");
    Bytes payload{static_cast<unsigned char>(leaf.path.size()), P2MR_CONTROL_BYTE};
    for (const auto& node : leaf.path) payload.insert(payload.end(), node.begin(), node.end());
    payload.insert(payload.end(), leaf.body.begin(), leaf.body.end());
    for (size_t i = 0; i < leaf.keys.size(); ++i) {
        const auto& key = leaf.keys[i];
        const auto msg = P2MRSignMessage(key.suite, key.commitment, digest);
        messages.push_back(HexStr(msg));
        if (!finalize) continue;
        const auto sig = ReadSignature(request.params[5][i], key.suite, allowStateful);
        if (key.suite == P2MR_SUITE_SHRINCS)
            mode = sig.front() == 255 ? "stateless" : "stateful";
        payload.insert(payload.end(), key.key.begin(), key.key.end());
        payload.insert(payload.end(), sig.begin(), sig.end());
    }
    result.pushKV("messages", messages);
    if (finalize) {
        tx.vin[0].scriptSig = Envelope(payload);
        const CTransaction signedTx(tx);
        CachingTransactionSignatureChecker verifier(&signedTx, 0, prev.nValue, false, data, true);
        CScriptWitness empty;
        ScriptError err;
        Require(VerifyScript(tx.vin[0].scriptSig, prev.scriptPubKey, &empty, SCRIPT_VERIFY_LEGACY_P2MR, verifier, &err),
                "Invalid legacy authorization");
        CScriptWitness normalized;
        int64_t cost = 0;
        Require(DecodeLegacyP2MR(tx.vin[0].scriptSig, normalized, &err) &&
                GetP2MRInputCost(normalized, cost, &err, true), "Invalid legacy spend cost");
        result.pushKV("p2mrcost", cost);
        result.pushKV("shrincs_mode", std::string(mode));
        Require(fee >= GetDogecoinMinRelayFee(signedTx, signedTx.GetTotalSize(), false), "Fee below relay minimum");
    }
    result.pushKV("complete", finalize);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    return result;
}
} // namespace

void RegisterLegacyWalletRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[] = {
        {"wallet", "legacyp2mrpolicy", &LegacyPolicy, false, {"version","leaves","proofs"}},
        {"wallet", "listlegacyp2mr", &ListLegacy, false, {}},
        {"wallet", "fundlegacyp2mr", &FundLegacy, false, {"scriptPubKey","amount"}},
        {"wallet", "spendlegacyp2mr", &SpendLegacy, false, {"txid","vout","leaf","address","fee","signatures"}},
    };
    for (const auto& cmd : commands) table.appendCommand(cmd.name, &cmd);
}
