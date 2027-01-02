"""Exercise the same regtest chain with and without the opt-in DIP schedule."""
from .blocktools import add_witness_commitment, create_block, create_coinbase
from .script import CScript, OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_CHECKSIG
from .util import assert_equal, get_bip9_status
from .dogecoin_activation import VB_PERIOD


class DogecoinProfile:
    legacy_nodes = ()
    hp = 3 * VB_PERIOD
    check_delay = 100

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_option('--dip-active', action='store_true', default=False,
                          help='Schedule P2MR on a DIP regtest build')

    def profile_args(self):
        if not self.active:
            return []
        return ['-p2mrheight=%d' % self.hp]

    def setup_chain(self):
        self.active = self.options.dip_active
        self.check_height = self.hp + self.check_delay
        assert self.setup_clean_chain
        super().setup_chain()
        if self.active:
            for i in range(self.num_nodes):
                if i in self.legacy_nodes:
                    continue
                with open('%s/node%d/dogecoin.conf' % (self.options.tmpdir, i), 'a') as conf:
                    for arg in self.profile_args():
                        conf.write('\n' + arg[1:] + '\n')

    def finish_profile(self, node):
        # P2MR alone never disables legacy coinbase payouts.
        assert self.hp <= node.getblockcount() <= self.check_height - 2
        if node.getblockcount() < self.check_height - 2:
            node.generate(self.check_height - 2 - node.getblockcount())
        for height in (self.check_height - 1, self.check_height):
            prev = node.getbestblockhash()
            cb = create_coinbase(height)
            cb.vout[0].scriptPubKey = CScript([OP_DUP, OP_HASH160, b'x'*20, OP_EQUALVERIFY, OP_CHECKSIG])
            cb.rehash()
            block = create_block(int(prev, 16), cb, node.getblockheader(prev)['time'] + 1)
            if height == self.check_height:
                # A mismatched witness nonce must never advance the tip.
                add_witness_commitment(block)
                block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [b'\x01' * 32]
                block.solve()
                result = node.submitblock(block.serialize(True).hex())
                assert_equal(result, 'bad-witness-merkle-match' if self.active else 'unexpected-witness')
                assert_equal(node.getbestblockhash(), prev)
                # Witness changes do not change the header hash. Give the
                # valid candidate its own header so submitblock checks it.
                block.nNonce += 1
                if self.active:
                    block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [bytes(32)]
            block.solve()
            assert_equal(node.submitblock(block.serialize(self.active).hex()), None)
            assert_equal(node.getbestblockhash(), block.hash)
            assert_equal(node.getblockcount(), height)
        if self.active:
            address = node.getnewp2mraddress('B')['address']
            tip = node.generatetoaddress(1, address)[0]
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(node.getblockcount(), self.check_height + 1)
        for deployment in ('csv', 'segwit'):
            status = get_bip9_status(node, deployment)
            assert_equal(status['status'], 'started')
            assert_equal(status['since'], VB_PERIOD)
        print('Verified DIP active=%s at height %d' % (self.active, node.getblockcount()))

    def signed_p2mr(self, node):
        from decimal import Decimal
        address = node.getnewp2mraddress('B')['address']
        raw = node.createrawtransaction([], {address: 10})
        funded = node.signrawtransaction(node.fundrawtransaction(raw)['hex'])
        assert funded['complete']
        txid = node.sendrawtransaction(funded['hex'])
        assert txid in node.getblock(node.generate(1)[0])['tx']
        coin, = [u for u in node.listp2mrunspent() if u['txid'] == txid and u['address'] == address]
        raw = node.createrawtransaction([{'txid': txid, 'vout': coin['vout']}],
                                        {node.getnewaddress(): Decimal('9.9')})
        signed = node.signrawtransaction(raw)
        assert signed['complete']
        return signed['hex']
