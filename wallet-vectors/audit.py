"""Decode the public regtest fixtures and recompute wallet signing messages.
Signature verification belongs to the two nodes. No signing key is needed.
"""
import gzip
import hashlib
import json
from pathlib import Path

from replay import GENESIS, ROOT, SCHEDULE, blockid

G = bytes.fromhex(GENESIS)[::-1]


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(x):
    return hashlib.sha256(x).digest()


def txhash(x):
    return sha(sha(x))


def tag(name, payload):
    return sha(sha(name.encode()) * 2 + payload)


def u32(n):
    return n.to_bytes(4, 'little')


def cs(n):
    if n < 253:
        return bytes([n])
    check(n <= 65535, 'outside corpus length range')
    return b'\xfd' + n.to_bytes(2, 'little')


def vec(x):
    return cs(len(x)) + x


def number(x):
    return int.from_bytes(x, 'little')


def address(spk):
    # This corpus uses dcrt witness v2, 32-byte programs.
    if len(spk) != 34 or spk[:2] != b'\x52\x20':
        return None
    hrp = b'dcrt'
    bits = int.from_bytes(spk[2:], 'big') << 4
    words = [2] + [(bits >> i) & 31 for i in range(255, -1, -5)]
    chk = 1
    for v in [x >> 5 for x in hrp] + [0] + [x & 31 for x in hrp] + words + [0]*6:
        top = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i, g in enumerate([0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]):
            if top & (1 << i):
                chk ^= g
    chk ^= 0x2bc830a3
    words += [(chk >> i) & 31 for i in range(25, -1, -5)]
    return 'dcrt1' + ''.join('qpzry9x8gf2tvdw0s3jn54khce6mua7l'[x] for x in words)


class Reader:
    def __init__(self, data):
        self.data, self.i = data, 0

    def read(self, n):
        i = self.i
        self.i += n
        check(self.i <= len(self.data), 'truncated field')
        return self.data[i:self.i]

    def count(self):
        n = self.read(1)[0]
        if n < 253:
            return n
        check(n == 253, 'unexpected CompactSize width')
        n = number(self.read(2))
        check(n >= 253, 'non-minimal length')
        return n

    def blob(self):
        return self.read(self.count())

    def tx(self):
        start = self.i
        ver = self.read(4)
        wit = self.data[self.i] == 0
        if wit:
            check(self.read(2) == b'\0\1', 'marker/flag')
        a = self.i
        ins = [(self.read(36), self.blob(), self.read(4)) for _ in range(self.count())]
        outs = [(self.read(8), self.blob()) for _ in range(self.count())]
        b = self.i
        stacks = [[self.blob() for _ in range(self.count())] if wit else [] for _ in ins]
        lock = self.read(4)
        return ver, ins, outs, stacks, lock, ver+self.data[a:b]+lock, self.data[start:self.i]


def coin(o):
    return o[0] + vec(o[1])


def leaf(v, body):
    return tag('TapLeaf', bytes([v])+vec(body))


def policy_b(pub):
    return leaf(210, bytes([0,1,4,1,1])+tag('DogePQ/SegWitKey/v1', bytes([4])+vec(pub)))


def details(tx, height, label, prev, headers):
    ver, ins, outs, stacks, lock, base, raw = tx
    y = txhash(base)
    outputs = b''.join(map(coin, outs))
    outvec = cs(len(outs))+outputs
    weight = 3*len(base)+len(raw)
    result = dict(name=label, height=height, version=number(ver), locktime=number(lock),
                  txid=y[::-1], wtxid=txhash(raw)[::-1], raw=raw, stripped=base,
                  weight=weight, vbytes=(weight+3)//4, inputs=[],
                  outputs=[dict(index=i, koinu=number(a), script=s, address=address(s))
                           for i,(a,s) in enumerate(outs)])
    if ins[0][0] == bytes(32)+u32(0xffffffff):
        result['coinbase'] = True
        return result
    coins = [coin(prev[p][0]) for p,_,_ in ins]
    result['fee_koinu'] = sum(number(x[:8]) for x in coins)-sum(number(x[0]) for x in outs)
    check(result['fee_koinu'] >= 0, 'negative fee')
    keys = []
    for i, (p,script,seq) in enumerate(ins):
        (a,spk), birth = prev[p]
        w = stacks[i]
        row = dict(txid=p[:32][::-1], vout=number(p[32:]), outpoint_wire=p, birth=birth,
                   koinu=number(a), prev_script=spk, address=address(spk), sequence=number(seq),
                   script_sig=script, witness=w)
        result['inputs'].append(row)
        if script:
            r = Reader(script)
            sig, pub = r.blob(), r.blob()
            keys.append(pub)
            flag = sig[-1]
            check(flag in (1,129) and r.i == len(script), 'legacy pushes')
            signing = [(p,script,seq)] if flag == 129 else ins
            pre = ver+cs(len(signing))+b''.join(q+vec(spk if q==p else b'')+s for q,_,s in signing)
            row.update(pubkey=pub, sighash=flag, ecdsa_digest=txhash(pre+outvec+lock+u32(flag)))
        if w and w[-1] == b'\xd3':
            body = w[-2]
            root = leaf(210,body)
            check(root == spk[2:], 'P2MR program')
            hashes = [sha(b''.join(x)) for x in ([p for p,_,_ in ins], [c[:8] for c in coins],
                      [c[8:] for c in coins], [s for _,_,s in ins])]
            pre = b'\0'+G+b'\0'+ver+lock+b''.join(hashes)+sha(outputs)+b'\2'+u32(i)
            spend = tag('DogePQ/SegWitSpend/v1',pre+root+b'\0'+u32(0xffffffff)+root)
            row.update(root=root, spend_digest=spend, clauses=[])
            for j,item in enumerate(w[1:-2]):
                suite = body[2+35*j]
                pub = item[1:1+{4:48,5:67,6:1793}[suite]]
                k = tag('DogePQ/SegWitKey/v1',bytes([suite])+vec(pub))
                check(k == body[5+35*j:37+35*j], 'key commitment')
                d = tag('DogePQ/SegWitSign/v1',bytes([suite,j])+k+spend)
                row['clauses'].append(dict(suite=suite, key=k, pubkey=pub, sign_digest=d))
    if stacks[-1] and stacks[-1][-1] == b'\xd7':
        # PSTB: the witness is [signature, body, d7] and body = C || P.
        check(len(stacks[-1]) == 3, 'PSTB witness')
        sig, body, _ = stacks[-1]
        check(len(body) == 80, 'PSTB body')
        root = leaf(214,body)
        check(root == coins[-1][-32:], 'PSTB program')
        pub = body[32:]
        r = policy_b(pub)
        check(len(outs) == 1 and outs[0][1] == b'\x52\x20'+r, 'PSTB pays the migration key')
        path = 'DogePQ/PSTB/'
        data = dict(body=body, C=body[:32], P=pub, R=r, root=root, Y=y, delay=number(ins[-1][2]),
                    mode='stateless' if sig[0]==255 else 'stateful')
        result['pstb'] = data
        if len(ins)==1:
            data.update(refund_digest=tag(path+'Refund',G+y+coins[0]))
        else:
            t0 = ver+cs(len(keys))+b''.join(p+vec(s)+q for p,s,q in ins[:-1])+outvec+lock
            x = txhash(t0)
            check(tag(path+'Record',G+x)==body[:32], 'PSTB record')
            data.update(T0=t0, X=x, release_digest=tag(path+'Release',G+y+cs(len(ins))+b''.join(coins)))
    return result


def derive(dip):
    with gzip.open(ROOT/(dip+'.blocks.json.gz'),'rt') as f:
        corpus = json.load(f)
    prev, headers, selected = {}, {}, []
    tip = GENESIS
    for h,raw in enumerate(corpus['Blocks'],1):
        r = Reader(bytes.fromhex(raw))
        header = headers[h] = r.read(80)
        check(header[4:36][::-1].hex()==tip,'parent')
        tip = blockid(raw)
        for _ in range(r.count()):
            tx = r.tx()
            tid = txhash(tx[5])
            name = corpus['Names'].get(tid[::-1].hex())
            if name:
                selected.append(details(tx,h,name,prev,headers))
            for i,out in enumerate(tx[2]):
                prev[tid+u32(i)] = out,h
        check(r.i == len(r.data),'trailing bytes')
    for c in corpus['Invalid']:
        r = Reader(bytes.fromhex(c['block']))
        check(r.read(80)[4:36] == headers[c['height']][4:36], 'wrong candidate parent')
        check(r.count() >= 2, 'missing candidate')
        r.tx()
        check(r.tx()[6].hex() == c['tx'], 'wrong negative transaction')
    check(len(selected)==len(corpus['Names']), 'missing spend')
    return dict(schema=1, network='regtest', genesis=GENESIS, dip=dip, flags=SCHEDULE[dip],
                final_height=h, final_tip=tip, transactions=selected,
                reject=[dict(name=c['name'],height=c['height'],raw=c['tx'],reason=c['reason']) for c in corpus['Invalid']])


def multi(doc):
    # pstb-multi: one migration key for several commitments. Each sweep has its
    # own commitment and its own release digest; a stateful key never repeats a
    # position (height byte and index of the SHRINCS signature).
    tx = {t['name']: t for t in doc['transactions']}
    a, b = tx['release-replacement-larger-commitment'], tx['release-same-key-same-value']
    check(a['pstb']['P'] == b['pstb']['P'] and a['pstb']['R'] == b['pstb']['R'], 'same migration key')
    check(a['outputs'][0]['koinu'] == b['outputs'][0]['koinu'], 'same output value')
    check(a['pstb']['C'] != b['pstb']['C'] and a['pstb']['release_digest'] != b['pstb']['release_digest'], 'separate sweeps')
    key = tx['release-stateful-plan-1']['pstb']['P']
    seen = set()
    for name in ('release-stateful-plan-1', 'release-stateful-plan-2', 'release-stateful-plan-3'):
        t = tx[name]
        check(t['pstb']['P'] == key and t['pstb']['mode'] == 'stateful', name + ' stateful key')
        sig = t['inputs'][-1]['witness'][0]
        seen.add((sig[0], sig[17]))
    check(len(seen) == 3, 'stateful position used twice')
    late = tx['refund-stateless-after-exhaustion']['pstb']
    check(late['P'] == key and late['mode'] == 'stateless', 'exhausted key signs statelessly')
    for name in ('refund-unused-commitment', 'refund-small-commitment'):
        check(tx[name]['pstb']['C'] == a['pstb']['C'], name + ' refunds a commitment of the released plan')
    check(tx['refund-unused-commitment']['inputs'][0]['outpoint_wire'] != a['inputs'][-1]['outpoint_wire'], 'another funding')


def document(dip):
    doc = derive(dip)
    if dip == 'pstb-multi':
        multi(doc)
    return json.dumps(doc,default=bytes.hex,indent=2)+'\n'


if __name__ == '__main__':
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--write':
        # Make <name>.json from <name>.blocks.json.gz (after a new chain is recorded).
        (ROOT/(sys.argv[2]+'.json')).write_text(document(sys.argv[2]))
        raise SystemExit
    for name in SCHEDULE:
        check(document(name)==(ROOT/(name+'.json')).read_text(),name+' wallet fields differ')
        print('PASS',name)
