#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Exercise legacy payments with independent senders and recipients on regtest."""
import importlib.util
from decimal import Decimal as D
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import start_node, connect_nodes, sync_blocks, assert_raises_jsonrpc
from test_framework.mininode import COIN, CTransaction, FromHex
from test_framework.p2mr import K1Key, FalconKey, ShrincsKey, key_commitment, spend_digest, sign_message
from test_framework.p2mr_legacy import P521Key, legacy_spend

spec = importlib.util.spec_from_file_location("aux", Path(__file__).with_name("p2mr-wallet-aux.py"))
aux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aux)


class Payments(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        flags = ["-legacyp2mrheight=90", "-acceptnonstdtxn=0", "-txindex"]
        self.nodes = [start_node(i, self.options.tmpdir, flags) for i in range(2)]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def run_test(self):
        a, b = self.nodes
        a.generate(100)
        sync_blocks(self.nodes)
        genesis = bytes.fromhex(a.getblockhash(0))[::-1]
        ks = aux.ColdPolicy(genesis, 1, [[K1Key(), ShrincsKey()]])
        p = aux.ColdPolicy(genesis, 1, [[P521Key()]])
        hybrid = aux.ColdPolicy(genesis, 1, [[K1Key()], [P521Key(), FalconKey()]])
        other = aux.ColdPolicy(genesis, 1, [[FalconKey()]])
        local = ks.register(a)
        assert local['future_sweeps'][0]['max_bytes'] == 6142
        assert local['minimum_funding'] == D('0.016142')
        ka = local['regtest_address']
        pa = p.register(a)['regtest_address']
        data = hybrid.register(a)
        ha = data['regtest_address']
        assert not data['requires_pq'] and len(data['future_sweeps']) == 2
        assert data['minimum_funding'] == D('0.01') + data['future_sweeps'][1]['minimum_fee']
        remote = other.register(b)['regtest_address']
        ordinary = b.getnewaddress()
        assert "paylegacyp2mr" in a.help("paylegacyp2mr")

        def fail(message, method, *args):
            assert_raises_jsonrpc(-8, message, method, *args)

        def confirm(node, result):
            txid = node.sendrawtransaction(result['hex'])
            node.generate(1)
            sync_blocks(self.nodes)
            assert all(n.getrawtransaction(txid, 1)['confirmations'] == 1 for n in self.nodes)
            return txid

        for target in (ka, pa, ha):
            fail('minimum funding', a.fundlegacyp2mr, target, D('0.01'))
        fail('minimum funding', a.fundlegacyp2mr, ka, D('0.01614199'))
        assert a.fundlegacyp2mr(ka, D('0.016142'))['requires_pq']
        fail('registered', a.fundlegacyp2mr, remote, 10)
        fail('registered', a.fundlegacyp2mr, other.script.hex(), 10, True)
        fail('P2MR', a.fundlegacyp2mr, remote + ' ', 10, True)
        fail('invalid root', a.fundlegacyp2mr, aux.regtest_address(bytes(32)), 10, True)
        fail('minimum funding', a.fundlegacyp2mr, remote, D('0.015'), True)
        fail('every path', a.fundlegacyp2mr, ka, 10, False, ha)
        fail('registered', a.fundlegacyp2mr, ka, 10, False, remote)
        sent = a.fundlegacyp2mr(remote, 10, True, ka)
        assert not sent['policy_known'] and sent['requires_pq'] is None and 'warning' in sent
        assert sent['change_policy']['destination_requires_pq']
        assert sent['minimum_funding'] == D('0.019749')
        txid = confirm(a, sent)
        change = a.gettxout(txid, sent['change_vout'])
        assert change['p2mrenforced'] and change['scriptPubKey']['hex'] == ks.script.hex()
        # A remote recipient can spend without disclosing any leaf to the sender.
        other.sweep(b, [txid, sent['vout']], 0, ordinary, 125, 'none')
        b.generate(1)
        sync_blocks(self.nodes)
        # The only ordinary spendable coin at b is the 9 DOGE sweep.
        assert b.getbalance() == 9
        assert_raises_jsonrpc(-4, "Cannot discard protected change", b.fundlegacyp2mr,
                              remote, D('8.995'), False, remote)
        assert_raises_jsonrpc(-4, "Below minimum PQ change", b.fundlegacyp2mr,
                              remote, D('8.987'), False, remote)
        assert len(a.listlegacyp2mr()) == 3 and len(b.listlegacyp2mr()) == 1

        def fund(target, value=10):
            f = a.fundlegacyp2mr(target, value)
            return [confirm(a, f), f['vout']]

        x, y = fund(ka), fund(ha)
        inputs = [x + [0], y + [1]]
        pay = [[ordinary, D('5.8')], [remote, 4, True]]
        fee = D('0.2')
        fail('Fee below relay minimum', a.spendlegacyp2mr, *x, 0, ordinary, D('0.001'))
        # Even a short signature must leave room for stateless recovery.
        low = a.spendlegacyp2mr(*x, 0, ordinary, D('0.006121'))
        assert low['max_bytes'] == 6121 and 'fee_warning' in low
        fail('Fee below relay minimum', a.paylegacyp2mr, inputs, pay, D('0.001'), ka)
        fail('Fee below relay minimum', a.paylegacyp2mr, inputs, [[ordinary, D('0.002')]], D('0.011'), ka)
        fail('Duplicate', a.paylegacyp2mr, inputs * 2, pay, fee, ka)
        fail('registered', a.paylegacyp2mr, inputs, [[remote, 1]], fee, ka)
        fail('registered', a.paylegacyp2mr, inputs, [['p2mr:' + other.script.hex(), 1, True]], fee, ka)
        fail('registered', a.paylegacyp2mr, inputs, pay, fee, remote)
        fail('every path', a.paylegacyp2mr, inputs, pay, fee, ha)
        fail('Specify', a.paylegacyp2mr, inputs, pay, fee, '')
        fail('minimum PQ change', a.paylegacyp2mr, inputs, [[ordinary, D('19.79')]], fee, ka)
        fail('insufficient', a.paylegacyp2mr, inputs, [[ordinary, 20]], fee, ka)
        fail('minimum funding', a.paylegacyp2mr, inputs, [[ka, D('0.01')]], fee, ka)
        exact = a.paylegacyp2mr(inputs, [[ordinary, D('19.8')]], fee, '')
        assert len(exact['outputs']) == 1 and 'change_vout' not in exact
        assert a.paylegacyp2mr(inputs[::-1], pay, fee, ka)['inputs'][0]['leaf_index'] == 1
        preview = a.paylegacyp2mr(inputs, pay, fee, ka)
        assert preview['change_amount'] == D('10') and preview['change_vout'] == 2
        assert [r['destination_requires_pq'] for r in preview['outputs']] == [False, None, True]
        assert 'warning' in preview['outputs'][1] and preview['outputs'][2]['change']
        assert preview['inputs'][1]['leaf_requires_pq'] and not preview['inputs'][1]['requires_pq']
        tx = FromHex(CTransaction(), preview['hex'])
        assert [(v.prevout.hash, v.prevout.n) for v in tx.vin] == [(int(t, 16), n) for t, n, _ in inputs]
        assert [(bytes(out.scriptPubKey), out.nValue) for out in tx.vout] == [
            (bytes.fromhex(b.validateaddress(ordinary)['scriptPubKey']), 580000000),
            (other.script, 4 * COIN), (ks.script, 10 * COIN)]
        prev = [(10 * COIN, policy.script) for policy in (ks, hybrid)]
        signatures = []
        for i, policy in enumerate((ks, hybrid)):
            leaf = policy.leaves[inputs[i][2]]
            digest = legacy_spend(spend_digest(genesis, tx, prev, i, policy.root, leaf.hash))
            msgs = [sign_message(k.suite, key_commitment(k.suite, k.pk), digest) for k in leaf.signers]
            assert [m.hex() for m in msgs] == preview['inputs'][i]['messages']
            signatures.append([k.sign(m).hex() for k, m in zip(leaf.signers, msgs)])
        fail('signature array', a.paylegacyp2mr, inputs, pay, fee, ka, signatures[:1])
        fail('Invalid legacy', a.paylegacyp2mr, inputs, pay[::-1], fee, ka, signatures)
        fail('Invalid legacy', a.paylegacyp2mr, inputs, pay, D('0.3'), ka, signatures)
        bad = signatures[1][0]
        fail('Invalid legacy', a.paylegacyp2mr, inputs, pay, fee, ka,
             [signatures[0], ['00' * (len(bad) // 2), signatures[1][1]]])
        done = a.paylegacyp2mr(inputs, pay, fee, ka, signatures)
        assert done['complete'] and done['p2mrcost'] == preview['max_p2mrcost'] == 3575
        assert done['signed_bytes'] == preview['max_bytes'] == len(bytes.fromhex(done['hex']))
        paid = confirm(a, done)
        assert a.gettxout(*x) is None and a.gettxout(*y) is None
        assert a.gettxout(paid, 2)['p2mrenforced'] and b.gettxout(paid, 1)['p2mrenforced']
        # Re-spend the exact protected change and check that the peer enforces it.
        ks.sweep(a, [paid, 2], 0, ordinary, 800, 'stateless')
        a.generate(1)
        sync_blocks(self.nodes)
        assert b.gettxout(paid, 2) is None
        costly = [fund(pa) + [0] for _ in range(8)]
        fail('cost limit', a.paylegacyp2mr, costly, [[ordinary, 10]], fee, ka)
        assert a.verifychain(4, 0) and b.verifychain(4, 0)


if __name__ == '__main__':
    Payments().main()
