# Dogecoin Core and DogeGo interoperability on regtest

This Linux experiment implements [P2MR](https://github.com/skardas/dips/blob/7ea26be/DIP-P2MR.md)
and [PSTB v2](https://github.com/skardas/dips/blob/7ea26be/DIP-PSTB.md).
Use disposable data directories and test coins only. Public networks have no activation.

Core builds the commitment and release digests from its own UTXO view,
checks legacy scripts, enforces both height boundaries and validates blocks.
DogeGo creates the plans and signs payments and refunds. Both nodes use the same
Go implementations of P-521, SHRINCS and Falcon through a C archive on the Core side.
These tests cannot independently validate those shared primitives.
Core has no PQ wallet or package submission RPC. For CPFP, DogeGo accepts the
package and Core verifies both transactions in the resulting block.
The harness exchanges full witness blocks with compact block negotiation disabled.

## Build and test

Use the standard Core build dependencies, Python 3, a C compiler and Go
(tested with Go 1.26.3). Check out [DogeGo dip-pstb at f94d0e7](https://github.com/skardas/dogego/commit/f94d0e7e606ef19c7fbb46b5f9387658e3b16652)
next to this repository. Run from the Core root.

```sh
go_root=$(cd ../dogego/core && pwd)
contrib/dip/build-verifier.sh "$go_root"
./autogen.sh
./configure --without-gui --disable-wallet --without-miniupnpc --disable-bench CXXFLAGS="-O0 -g0 -DENABLE_DIP_REGTEST"
make -j4 LIBS="$PWD/src/libdip.a -ldl -lpthread"
contrib/dip/test.sh "$go_root"
```

Run in an isolated network with loopback enabled. The runner uses disposable
RPC credentials and adds tests via a Go overlay without editing DogeGo.
It runs the Core unit suite, the relevant Go package tests and all regtests.
Pass `'^TestCore'` as a second argument to restrict the regtest portion to
cross-node cases. Set `CORE_P2MR_BIN` to an absolute path to a separately
built `p2mr` daemon to use that binary for first-DIP peers. By default the
runner uses the same binary with PSTB disabled on those peers.

## Regtest schedules

Start a fresh chain when moving from the earlier profile. From the first
P2MR block, both implementations enforce BIP68 and BIP147 NULLDUMMY,
including on transactions without witnesses. Both PSTB phases inherit
these rules. Every sweep also requires strict DER with hash type 0x81
even if the ordinary BIP66 height has not been reached.

Use identical flags on Core and DogeGo. Start Core with `-regtest` and
DogeGo with `-network=regtest`.

- For P2MR alone use `-p2mrheight=120`.
- For migration use `-p2mrheight=117 -pstbcommitheight=118 -pstbheight=130`.

Core saves the heights in `regtest/dip-heights` before opening the block
index. An omitted or changed height fails startup. Use a new directory
for each schedule. Never postpone mandatory enforcement after signing.
Inspect `getblockchaininfo.softforks` for current enforcement on Core.
Mempool and mining decisions use the next height.

In the migration example, protected funding starts at 118. Ordinary legacy
payments continue through 129. From 130 every exact P2PKH spend requires
a sweep. New exact P2PKH outputs, including change and mining payouts, are
forbidden. Switch mining to a supported address before that block.
A commitment confirmed at 119 can fund a sweep at 130. A commitment at
131 must wait until 141. Coinbase maturity also applies. A refund requires
a refund key chosen before signing and a 300-block delay from confirmation.

## Coverage

- Identical AuxPoW candidates submitted to disconnected nodes at the
  P2MR and PSTB boundaries. The tests check both tips, relative locks,
  empty and nonempty multisig dummy items, DER framing and hash type.
- All four P2MR policies, relay in both directions, AuxPoW from both nodes,
  invalid signatures, missing witness commitments and shared budget boundaries.
- Protected and premature funding on competing chains, legacy signature
  locks, activation, mempool removal, first-block migration, disconnect,
  reconsideration, compatible P2MR-only peers and restart.
- Mature and early sweeps, 695 and 696 legacy inputs, a fee-paying child,
  independent refunds during and after preparation, and conflicting spends.

For the upstream AuxPoW RPC tests, use a separate wallet-enabled Core build
with Berkeley DB and the Python dependencies in [qa/README.md](../../qa/README.md).
Run each of `auxpow.py`, `createauxblock.py` and `getauxblock.py` from
`qa/rpc-tests` with `--srcdir` pointing to that build's `src` directory.
These upstream tests use ordinary regtest settings.
