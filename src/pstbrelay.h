// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PSTBRELAY_H
#define BITCOIN_PSTBRELAY_H

// DIP-PSTB CPFP package relay with the existing messages only (inv, getdata,
// tx, notfound). A sweep refused only for its fee is kept in a small cache
// (parent first) or tried with its orphan children (child first). Built with
// --enable-dip-regtest only. Every function requires cs_main.

#include "amount.h"
#include "net.h"
#include "primitives/transaction.h"

#include <utility>
#include <vector>

class CValidationState;

namespace pstbrelay {

static const unsigned int MAX_LOWFEE_PARENTS = 100;
static const unsigned int MAX_LOWFEE_PARENTS_PER_PEER = 10;
static const size_t MAX_LOWFEE_PARENT_BYTES = 5000000;
static const int64_t LOWFEE_PARENT_EXPIRE_TIME = 20 * 60;
static const unsigned int MAX_PACKAGE_CHILD_CANDIDATES = 4;

/** A kept sweep counts as known (AlreadyHave). */
bool HaveLowFeeParent(const uint256& hash);

/** Parent first. If `tx` spends a kept sweep, try both as a package and
 * return true (handled: the caller stops processing `tx`); on success
 * `parent` is set, and the caller relays both. */
bool ProcessChild(NodeId peer, const CTransactionRef& tx, CTransactionRef& parent);

/** Child first. `tx` was refused with `state`. If it is a sweep refused only
 * for its fee, try it with each candidate (orphans that spend its output 0,
 * with their peers). Returns true if a package was accepted: `child` is set,
 * the caller erases that orphan and relays both. `eraseOrphans` lists invalid
 * candidates to erase. Else a sweep that passes the cheap checks is kept. */
bool ProcessParent(NodeId peer, const CValidationState& state, const CTransactionRef& tx,
                   const std::vector<std::pair<CTransactionRef, NodeId> >& candidates, CTransactionRef& child,
                   std::vector<uint256>& eraseOrphans);

/** Drop expired entries and entries whose inputs a block spent. */
void BlockConnected();

/** Drop a disconnected peer's entries. */
void ForgetPeer(NodeId peer);

/** Serving: the mempool sweep `hash` if it is the parent of a transaction
 * sent to this peer (it may not have been announced to it). */
CTransactionRef RequestableParent(NodeId peer, const uint256& hash);

/** Serving: `hash` was sent to this peer; its mempool sweep parent may be
 * asked for next. */
void TxSent(NodeId peer, const uint256& hash);

/** Fee filter: true if `hash` is a mempool sweep whose package (with its
 * children) pays at least `filterrate` (koinu per kB). The caller then skips
 * its own fee rate check for it. */
bool PackageMeetsFilter(const uint256& hash, CAmount filterrate);

} // namespace pstbrelay

#endif // BITCOIN_PSTBRELAY_H
