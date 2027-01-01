// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pstbrelay.h"

#include "consensus/validation.h"
#include "net_processing.h"
#include "pstbpackage.h"
#include "streams.h"
#include "txmempool.h"
#include "util.h"
#include "validation.h"
#include "version.h"

#include <algorithm>
#include <deque>
#include <map>

namespace pstbrelay {
namespace {
struct LowFeeParent {
    CTransactionRef tx;
    NodeId fromPeer;
    int64_t nTimeExpire;
    size_t nBytes;
};
std::map<uint256, LowFeeParent> mapLowFeeParents;
size_t nLowFeeParentBytes = 0;

// Per peer: mempool sweeps that are parents of transactions sent to it.
static const size_t MAX_REQUESTABLE_PER_PEER = 100;
std::map<NodeId, std::deque<uint256> > mapRequestable;

void Erase(std::map<uint256, LowFeeParent>::iterator it)
{
    nLowFeeParentBytes -= it->second.nBytes;
    mapLowFeeParents.erase(it);
}

void Prune(bool checkInputs)
{
    const int64_t nNow = GetTime();
    for (auto it = mapLowFeeParents.begin(); it != mapLowFeeParents.end();) {
        auto cur = it++;
        bool drop = cur->second.nTimeExpire <= nNow;
        if (!drop && checkInputs)
            drop = !pcoinsTip->HaveInputs(*cur->second.tx);
        if (drop) {
            LogPrint("mempool", "dropped low-fee PSTB parent %s\n", cur->first.ToString());
            Erase(cur);
        }
    }
}

bool Keep(const CTransactionRef& tx, NodeId peer)
{
    const uint256& hash = tx->GetHash();
    if (mapLowFeeParents.count(hash))
        return false;
    const size_t nBytes = ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION);
    if (nBytes > MAX_LOWFEE_PARENT_BYTES)
        return false;
    Prune(false);
    unsigned int nFromPeer = 0;
    for (const auto& entry : mapLowFeeParents)
        nFromPeer += entry.second.fromPeer == peer;
    if (nFromPeer >= MAX_LOWFEE_PARENTS_PER_PEER) {
        LogPrint("mempool", "not keeping low-fee PSTB parent %s: peer=%d already has %u\n", hash.ToString(), peer, nFromPeer);
        return false;
    }
    // Make room: drop the entries that expire first.
    while (!mapLowFeeParents.empty() &&
           (mapLowFeeParents.size() >= MAX_LOWFEE_PARENTS || nLowFeeParentBytes + nBytes > MAX_LOWFEE_PARENT_BYTES)) {
        auto oldest = mapLowFeeParents.begin();
        for (auto it = mapLowFeeParents.begin(); it != mapLowFeeParents.end(); ++it)
            if (it->second.nTimeExpire < oldest->second.nTimeExpire)
                oldest = it;
        Erase(oldest);
    }
    mapLowFeeParents.emplace(hash, LowFeeParent{tx, peer, GetTime() + LOWFEE_PARENT_EXPIRE_TIME, nBytes});
    nLowFeeParentBytes += nBytes;
    LogPrint("mempool", "kept low-fee PSTB parent %s from peer=%d (%u kept, %u bytes)\n", hash.ToString(), peer,
             mapLowFeeParents.size(), nLowFeeParentBytes);
    return true;
}
} // namespace

bool HaveLowFeeParent(const uint256& hash)
{
    return mapLowFeeParents.count(hash) > 0;
}

bool ProcessChild(NodeId peer, const CTransactionRef& tx, CTransactionRef& parent)
{
    AssertLockHeld(cs_main);
    if (tx->vin.size() != 1)
        return false;
    auto it = mapLowFeeParents.find(tx->vin[0].prevout.hash);
    if (it == mapLowFeeParents.end() || mempool.exists(tx->GetHash()))
        return false;
    const CTransactionRef sweep = it->second.tx;
    const NodeId sweepPeer = it->second.fromPeer;
    PSTBPackageResult res;
    if (AcceptPSTBPackage(mempool, sweep, tx, res)) {
        LogPrint("mempool", "accepted PSTB package %s + %s from peer=%d (parent first)\n", sweep->GetHash().ToString(),
                 tx->GetHash().ToString(), peer);
        Erase(it);
        parent = sweep;
        return true;
    }
    if (!res.parentError.empty()) {
        // The sweep itself fails: forget it. Only a DoS score is punished.
        if (res.parentDoS > 0)
            Misbehaving(sweepPeer, res.parentDoS);
        Erase(it);
    } else if (res.childDoS > 0) {
        Misbehaving(peer, res.childDoS);
    }
    return true;
}

bool ProcessParent(NodeId peer, const CValidationState& state, const CTransactionRef& tx,
                   const std::vector<std::pair<CTransactionRef, NodeId> >& candidates, CTransactionRef& child,
                   std::vector<uint256>& eraseOrphans)
{
    AssertLockHeld(cs_main);
    if (!IsFeeFloorReject(state) || !IsPSTBSweepShape(*tx))
        return false;
    for (size_t i = 0; i < candidates.size() && i < MAX_PACKAGE_CHILD_CANDIDATES; ++i) {
        const CTransactionRef& candidate = candidates[i].first;
        PSTBPackageResult res;
        if (AcceptPSTBPackage(mempool, tx, candidate, res)) {
            LogPrint("mempool", "accepted PSTB package %s + %s from peer=%d (child first)\n", tx->GetHash().ToString(),
                     candidate->GetHash().ToString(), peer);
            child = candidate;
            return true;
        }
        if (!res.parentError.empty()) {
            // The sweep itself fails: no child can help it.
            if (res.parentDoS > 0)
                Misbehaving(peer, res.parentDoS);
            return false;
        }
        if (!res.childError.empty()) {
            if (res.childDoS > 0)
                Misbehaving(candidates[i].second, res.childDoS);
            eraseOrphans.push_back(candidate->GetHash());
        }
    }
    std::string reason;
    if (PrecheckPSTBPackageParent(mempool, tx, reason))
        Keep(tx, peer);
    else
        LogPrint("mempool", "not keeping low-fee PSTB parent %s: %s\n", tx->GetHash().ToString(), reason);
    return false;
}

void BlockConnected()
{
    LOCK(cs_main);
    Prune(true);
}

void ForgetPeer(NodeId peer)
{
    unsigned int nErased = 0;
    for (auto it = mapLowFeeParents.begin(); it != mapLowFeeParents.end();) {
        auto cur = it++;
        if (cur->second.fromPeer == peer) {
            Erase(cur);
            ++nErased;
        }
    }
    if (nErased)
        LogPrint("mempool", "dropped %u low-fee PSTB parents of peer=%d\n", nErased, peer);
    mapRequestable.erase(peer);
}

CTransactionRef RequestableParent(NodeId peer, const uint256& hash)
{
    auto it = mapRequestable.find(peer);
    if (it == mapRequestable.end() || std::find(it->second.begin(), it->second.end(), hash) == it->second.end())
        return CTransactionRef();
    return mempool.get(hash);
}

void TxSent(NodeId peer, const uint256& hash)
{
    const CTransactionRef tx = mempool.get(hash);
    if (!tx || tx->vin.size() != 1)
        return;
    const CTransactionRef parent = mempool.get(tx->vin[0].prevout.hash);
    if (!parent || !IsPSTBSweepShape(*parent))
        return;
    std::deque<uint256>& q = mapRequestable[peer];
    q.push_back(parent->GetHash());
    if (q.size() > MAX_REQUESTABLE_PER_PEER)
        q.pop_front();
}

bool PackageMeetsFilter(const uint256& hash, CAmount filterrate)
{
    LOCK(mempool.cs);
    auto it = mempool.mapTx.find(hash);
    if (it == mempool.mapTx.end() || it->GetCountWithDescendants() < 2 || !IsPSTBSweepShape(it->GetTx()))
        return false;
    return CFeeRate(it->GetModFeesWithDescendants(), it->GetSizeWithDescendants()).GetFeePerK() >= filterrate;
}

} // namespace pstbrelay
