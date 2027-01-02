"""Exercise the same regtest chain with and without the opt-in DIP schedule."""
from .blocktools import create_block, create_coinbase
from .script import CScript, OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_CHECKSIG
from .util import assert_equal, get_bip9_status
from .dogecoin_activation import VB_PERIOD


class DogecoinProfile:
    legacy_nodes = ()
    hp = 3 * VB_PERIOD
    sunset_delay = 100

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_option('--dip-active', action='store_true', default=False,
                          help='Schedule P2MR, PSTB commitment and sunset on a DIP regtest build')

    def profile_args(self):
        if not self.active:
            return []
        return ['-p2mrheight=%d' % self.hp, '-pstbcommitheight=%d' % (self.hp + 1),
                '-pstbheight=%d' % self.hs]

    def setup_chain(self):
        self.active = self.options.dip_active
        self.hs = self.hp + self.sunset_delay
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
        # Prove enforcement at sunset using the same legacy output on both sides.
        assert self.hp <= node.getblockcount() <= self.hs - 2
        if node.getblockcount() < self.hs - 2:
            node.generate(self.hs - 2 - node.getblockcount())
        for height in (self.hs - 1, self.hs):
            prev = node.getbestblockhash()
            cb = create_coinbase(height)
            cb.vout[0].scriptPubKey = CScript([OP_DUP, OP_HASH160, b'x'*20, OP_EQUALVERIFY, OP_CHECKSIG])
            cb.rehash()
            block = create_block(int(prev, 16), cb, node.getblockheader(prev)['time'] + 1)
            block.solve()
            result = node.submitblock(block.serialize(True).hex())
            if self.active and height == self.hs:
                assert_equal(result, 'bad-dip-frame-or-budget')
                assert_equal(node.getbestblockhash(), prev)
                address = node.getnewp2mraddress('B')['address']
                tip = node.generatetoaddress(1, address)[0]
                assert_equal(node.getbestblockhash(), tip)
            else:
                assert_equal(result, None)
                assert_equal(node.getbestblockhash(), block.hash)
            assert_equal(node.getblockcount(), height)
        for deployment in ('csv', 'segwit'):
            status = get_bip9_status(node, deployment)
            assert_equal(status['status'], 'started')
            assert_equal(status['since'], VB_PERIOD)
        print('Verified DIP active=%s at height %d' % (self.active, self.hs))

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
