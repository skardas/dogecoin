"""Legacy Key Migration Safety (LKMS): an independent check of the shared
wallet coverage fixtures in pstb-coverage.json.

Standard library only. No node, no wallet and no real keys: the public keys
come from fixed test seeds. The script recomputes every expected value (key
identity and both P2PKH addresses, coverage, exposure, group status, the
summary and the batch partition) from the facts of each case.

    python3 -B wallet-vectors/coverage/coverage.py            # check
    python3 -B wallet-vectors/coverage/coverage.py --write    # recompute "expected"

These rules are wallet policy only. They never change what a node accepts.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FILE = HERE / 'pstb-coverage.json'

# --- hashes, keys and addresses --------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def _ripemd160_py(msg):
    # Plain RIPEMD-160, for Python builds whose OpenSSL lacks it.
    def rol(x, n):
        return ((x << n) | (x >> (32 - n))) & 0xffffffff
    fs = [lambda x, y, z: x ^ y ^ z, lambda x, y, z: (x & y) | (~x & z),
          lambda x, y, z: (x | ~y) ^ z, lambda x, y, z: (x & z) | (y & ~z),
          lambda x, y, z: x ^ (y | ~z)]
    kl = [0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]
    kr = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0]
    rl = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    rr = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    sl = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    sr = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    data = msg + b'\x80' + b'\0' * ((55 - len(msg)) % 64) + (8 * len(msg)).to_bytes(8, 'little')
    for off in range(0, len(data), 64):
        x = [int.from_bytes(data[off + 4 * i:off + 4 * i + 4], 'little') for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            r = j // 16
            t = (rol((al + (fs[r](bl, cl, dl) & 0xffffffff) + x[rl[j]] + kl[r]) & 0xffffffff, sl[j]) + el) & 0xffffffff
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t
            t = (rol((ar + (fs[4 - r](br, cr, dr) & 0xffffffff) + x[rr[j]] + kr[r]) & 0xffffffff, sr[j]) + er) & 0xffffffff
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t
        t = (h[1] + cl + dr) & 0xffffffff
        h[1] = (h[2] + dl + er) & 0xffffffff
        h[2] = (h[3] + el + ar) & 0xffffffff
        h[3] = (h[4] + al + br) & 0xffffffff
        h[4] = (h[0] + bl + cr) & 0xffffffff
        h[0] = t
    return b''.join(v.to_bytes(4, 'little') for v in h)


def hash160(b):
    try:
        r = hashlib.new('ripemd160')
        r.update(sha256(b))
        return r.digest()
    except ValueError:
        return _ripemd160_py(sha256(b))


P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P


def point_mul(k):
    r, q = None, G
    while k:
        if k & 1:
            r = point_add(r, q)
        q = point_add(q, q)
        k >>= 1
    return r


def seed_key(seed):
    """secret = SHA256("lkms-fixture/" || seed) as a big-endian number (mod n)."""
    k = int.from_bytes(sha256(b'lkms-fixture/' + seed.encode()), 'big') % N
    assert k, seed
    x, y = point_mul(k)
    comp = bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')
    unc = b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
    return comp, unc


B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def base58check(payload):
    data = payload + sha256(sha256(payload))[:4]
    n = int.from_bytes(data, 'big')
    s = ''
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return '1' * (len(data) - len(data.lstrip(b'\0'))) + s


def p2pkh_address(pub, version):
    return base58check(bytes([version]) + hash160(pub))


def key_identity(seed, version):
    comp, unc = seed_key(seed)
    return {'key_id': comp.hex(), 'pubkey_uncompressed': unc.hex(),
            'addresses': [p2pkh_address(comp, version), p2pkh_address(unc, version)]}


# --- coverage, exposure and status -----------------------------------------

def outpoint_sort_key(op):
    txid, n = op.split(':')
    return txid, int(n)


def coin_order(u):
    """Batch order: (confirmation height, txid as display hex, vout)."""
    txid, n = outpoint_sort_key(u['outpoint'])
    return u['height'], txid, n


def immature(u, next_height, maturity):
    return u['coinbase'] and u['height'] > 0 and next_height - u['height'] < maturity


def key_report(case, key, version, keyinfo):
    ref = key['ref']
    facts = case['facts']
    tip = case['tip']
    nxt = tip + 1
    plans = case.get('plans', [])
    active = [p for p in plans if p['active']]
    target = target_plans(case)
    covering = {}
    for p in active:
        for op in p['inputs']:
            covering.setdefault(op, set()).add(p['id'])
    excluded = {x['outpoint']: x['reason'] for x in case.get('exclusions', [])}
    if ref.startswith('addr:'):
        ident = {'key_id': ref, 'addresses': [ref[5:]]}
        pubkey_known = False
    else:
        info = keyinfo[ref]
        ident = {'key_id': info['key_id'], 'addresses': info['addresses']}
        pubkey_known = key.get('pubkey_known', True)
    r = dict(ident)
    total = covered = 0
    total_amount = covered_amount = 0
    other = 0
    uncovered, imm, pending, conflicted, locked, watch = [], [], [], [], [], []
    for u in sorted((u for u in case['utxos'] if u['key'] == ref), key=coin_order):
        op = u['outpoint']
        if u.get('conflicted'):
            conflicted.append(op)
            continue
        kind = u.get('pending')
        if kind == 'spend' and op not in covering:
            pending.append({'outpoint': op, 'kind': 'spend'})
            continue
        if kind:
            pending.append({'outpoint': op, 'kind': kind})
        total += 1
        total_amount += u['value']
        if immature(u, nxt, case['coinbase_maturity']):
            imm.append(op)
        if u.get('user_locked'):
            locked.append(op)
        if u.get('watch_only') and u.get('signer', 'wallet') == 'none':
            watch.append(op)
        if op in covering:
            covered += 1
            covered_amount += u['value']
            if not (covering[op] & target):
                other += 1
            continue
        if op in excluded:
            reason = 'excluded'
        elif u['height'] == 0:
            reason = 'unconfirmed'
        elif u.get('user_locked'):
            reason = 'locked_by_user'
        elif u.get('watch_only') and u.get('signer', 'wallet') == 'none':
            reason = 'watch_only'
        else:
            reason = 'not_in_plan'
        item = {'outpoint': op, 'amount': u['value'], 'reason': reason}
        if reason == 'excluded':
            item['note'] = excluded[op]
        uncovered.append(item)
    reasons = []
    if not facts['synced']:
        reasons.append('not_synced')
    if not facts['scan_complete']:
        reasons.append('scan_incomplete')
    if facts.get('pruned_history'):
        reasons.append('pruned_history')
    if not pubkey_known:
        reasons.append('pubkey_unknown')
    status = 'unknown' if reasons else 'incomplete' if uncovered else 'complete'
    evidence = key.get('exposure_evidence', [])
    if evidence:
        exposure = 'known_exposed'
    elif (not key.get('history_complete', True) or not pubkey_known or not facts['synced']
          or not facts['scan_complete'] or facts.get('pruned_history')):
        exposure = 'unknown'
    else:
        exposure = 'no_known_exposure'
    r.update({
        'coverage_status': status, 'exposure_status': exposure,
        'first_exposed_txid': evidence[0]['txid'] if evidence else None,
        'total_utxos': total, 'total_amount': total_amount,
        'covered_utxos': covered, 'covered_amount': covered_amount,
        'covered_by_other_plans': other, 'uncovered': uncovered,
        'immature_coinbase': imm, 'pending': pending, 'conflicted': conflicted,
        'locked_by_user': locked, 'watch_only': watch,
        'scan_complete': not reasons, 'unknown_reasons': reasons,
    })
    return r


def target_plans(case):
    if case.get('group'):
        return {b['plan_id'] for b in case['group']['batches']}
    if 'target_plans' in case:
        return set(case['target_plans'])
    return {p['id'] for p in case.get('plans', []) if p['active']}


def combine(values, order):
    for v in order:
        if v in values:
            return v
    return order[-1]


def eligible(case):
    covered = {op for p in case.get('plans', []) if p['active'] for op in p['inputs']}
    excluded = {x['outpoint'] for x in case.get('exclusions', [])}
    refs = {k['ref'] for k in case['keys']}
    out = []
    for u in case['utxos']:
        if u['key'] not in refs or u['key'].startswith('addr:'):
            continue
        if (u.get('conflicted') or u.get('pending') or u['height'] == 0 or u['outpoint'] in covered
                or u['outpoint'] in excluded or u.get('user_locked')
                or (u.get('watch_only') and u.get('signer', 'wallet') == 'none')):
            continue
        out.append(u)
    return sorted(out, key=coin_order)


def confirmed_funding(case, f):
    return f['state'] == 'unspent' and f['height'] > 0 and f['height'] >= case['commit_height']


def older(inputs, f):
    """Every legacy coin must be confirmed before the commitment (0 < birth < h)."""
    return all(0 < u['height'] < f['height'] for u in inputs)


def chosen_funding(case, batch, inputs):
    """usable = unspent, confirmed at or after commit_height, and younger than
    every legacy coin of the batch. The user's choice if usable, else the
    oldest ready one, else the oldest usable one."""
    nxt = case['tip'] + 1
    usable = [f for f in batch['fundings'] if confirmed_funding(case, f) and older(inputs, f)]
    usable.sort(key=lambda f: (f['height'], outpoint_sort_key(f['outpoint'])))
    for f in usable:
        if f.get('chosen'):
            return f
    for f in usable:
        if nxt >= max(case['activation_height'], f['height'] + case['delay']):
            return f
    return usable[0] if usable else None


def group_facts(case, coverage):
    group = case['group']
    nxt = case['tip'] + 1
    plans = {p['id']: p for p in case['plans']}
    coins = {u['outpoint']: u for u in case['utxos']}
    out = []
    for b in group['batches']:
        inputs = [coins[op] for op in plans[b['plan_id']]['inputs'] if op in coins]
        f = chosen_funding(case, b, inputs)
        sweep = b.get('sweep')
        released = sweep in ('mempool', 'confirmed')
        mature = f is not None and nxt >= max(case['activation_height'], f['height'] + case['delay'])
        fee = None
        if f is not None:
            fee = sum(u['value'] for u in inputs) + f['amount'] - b['output_value']
        info = {
            'plan_id': b['plan_id'], 'chosen': f['outpoint'] if f else None,
            'released': released, 'sweep': sweep,
            'funded': released or f is not None, 'mature': released or mature,
            'activation': nxt >= case['activation_height'],
            'coinbase_immature': any(immature(u, nxt, case['coinbase_maturity']) for u in inputs),
            'not_older': f is None and any(confirmed_funding(case, x) and not older(inputs, x) for x in b['fundings']),
            'template': b.get('template_valid', True),
            'conflict': sweep == 'conflicted' or b.get('legacy_spent_elsewhere', False),
            'fee': fee,
        }
        info['fee_over'] = fee is not None and 'max_fee' in group and fee > group['max_fee']
        info['ready'] = (not released and not info['conflict'] and info['funded'] and mature
                         and info['activation'] and not info['coinbase_immature']
                         and info['template'] and not info['fee_over'])
        out.append(info)
    return out


def summarize(case, keys, coverage, exposure):
    facts = case['facts']
    s = {
        'legacy_key_count': len(keys),
        'total_utxos': sum(k['total_utxos'] for k in keys),
        'covered_utxos': sum(k['covered_utxos'] for k in keys),
        'uncovered_utxos': sum(len(k['uncovered']) for k in keys),
        'exposure_status': exposure, 'coverage_status': coverage,
    }
    total_amount = sum(k['total_amount'] for k in keys)
    covered_amount = sum(k['covered_amount'] for k in keys)
    s['coverage_percent'] = 100 if total_amount == 0 else covered_amount * 100 // total_amount
    reasons = []
    if not facts['synced']:
        reasons.append('not_synced')
    if not facts['scan_complete']:
        reasons.append('scan_incomplete')
    if facts.get('pruned_history'):
        reasons.append('pruned_history')
    if any(k['key_id'].startswith('addr:') for k in keys):
        reasons.append('pubkey_unknown')
    if coverage == 'incomplete':
        reasons.append('coverage_incomplete')
    if coverage == 'unknown':
        reasons.append('coverage_unknown')
    group = case.get('group')
    if not group:
        s.update({'total_batches': 0, 'funded_batches': 0, 'mature_batches': 0, 'ready_batches': 0,
                  'group_status': None})
        reasons.append('no_group')
        s['release_ready'] = False
        s['blocking_reasons'] = reasons
        return s, []
    batches = group_facts(case, coverage)
    remaining = [b for b in batches if not b['released']]
    s['total_batches'] = len(batches)
    s['funded_batches'] = sum(b['funded'] for b in batches)
    s['mature_batches'] = sum(b['mature'] for b in batches)
    s['ready_batches'] = sum(b['ready'] for b in batches)
    conflict = any(b['conflict'] for b in batches)
    if group.get('cancelled'):
        status = 'cancelled'
    elif all(b['sweep'] == 'confirmed' for b in batches):
        status = 'completed'
    elif conflict:
        status = 'conflicted'
    elif group.get('reorg_pending'):
        status = 'reorg_pending'
    elif any(b['released'] for b in batches):
        status = 'partially_released'
    elif coverage == 'incomplete' or any(not b['funded'] for b in remaining):
        status = 'awaiting_funding'
    elif any(not b['mature'] or not b['activation'] for b in remaining):
        status = 'awaiting_maturity'
    elif any(b['coinbase_immature'] for b in remaining):
        status = 'awaiting_coinbase_maturity'
    elif coverage == 'unknown':
        status = 'awaiting_maturity'
    else:
        status = 'ready'
    s['group_status'] = status
    if group.get('cancelled'):
        reasons.append('cancelled')
    if conflict:
        reasons.append('conflicted')
    if group.get('reorg_pending'):
        reasons.append('reorg_pending')
    if not remaining:
        reasons.append('nothing_to_release')
    if any(not b['funded'] for b in remaining):
        reasons.append('batch_unfunded')
    if any(b['funded'] and not b['mature'] for b in remaining):
        reasons.append('funding_immature')
    if any(not b['activation'] for b in remaining):
        reasons.append('activation_not_reached')
    if any(b['coinbase_immature'] for b in remaining):
        reasons.append('coinbase_immature')
    if any(b['not_older'] for b in remaining):
        reasons.append('input_not_older')
    if any(not b['template'] for b in remaining):
        reasons.append('template_missing')
    if group.get('stateful') and group.get('sized_for_stateful') and \
            group.get('stateful_remaining', 0) < len(remaining):
        reasons.append('signing_capacity')
    if any(b['fee_over'] for b in remaining):
        reasons.append('fee_limit')
    s['release_ready'] = not reasons
    s['blocking_reasons'] = reasons
    return s, batches


# --- batching ----------------------------------------------------------------

def cs_len(n):
    return 1 if n < 253 else 3 if n <= 0xffff else 5


def batch_weight(sizes, p):
    """Sweep weight: n legacy inputs, the commitment input (empty scriptSig, the
    release witness) and the one 43-byte output."""
    n = len(sizes)
    stripped = 4 + cs_len(n + 1) + sum(sizes) + 41 + 1 + 43 + 4
    witness = 2 + n + p['release_witness_bytes']
    return 4 * stripped + witness


def fits(sizes, sigops, p):
    return (batch_weight(sizes, p) <= p['max_weight'] and p['release_cost'] + len(sizes) <= p['max_cost']
            and sigops <= p['max_sigops_cost'])


def plan_batches(coins, p):
    """Greedy: keep adding coins in batch order while every limit holds."""
    size = {'compressed': p['input_bytes_compressed'], 'uncompressed': p['input_bytes_uncompressed']}
    batches, cur, sizes, sigops = [], [], [], 0
    for c in coins:
        s = size[c['form']]
        if fits(sizes + [s], sigops + p['input_sigops_cost'], p):
            cur.append(c)
            sizes.append(s)
            sigops += p['input_sigops_cost']
            continue
        if not cur:
            raise ValueError('a coin does not fit in an empty sweep')
        batches.append((cur, sizes))
        cur, sizes, sigops = [c], [s], p['input_sigops_cost']
        if not fits(sizes, sigops, p):
            raise ValueError('a coin does not fit in an empty sweep')
    if cur:
        batches.append((cur, sizes))
    return batches


def ceil_div(a, b):
    return -(-a // b)


def batch_json(coins, sizes, p):
    w = batch_weight(sizes, p)
    vsize = ceil_div(w, 4)
    sweep_fee = ceil_div(p['fee_rate'] * vsize, 1000)
    refund_vsize = ceil_div(4 * (4 + 1 + 41 + 1 + 43 + 4) + 2 + p['release_witness_bytes'], 4)
    refund_fee = ceil_div(p['fee_rate'] * refund_vsize, 1000)
    return {
        'outpoints': [c['outpoint'] for c in coins],
        'legacy_total': sum(c['value'] for c in coins),
        'weight': w, 'vsize': vsize, 'cost': p['release_cost'] + len(coins),
        'est_fee': max(p['min_commitment'], sweep_fee, refund_fee + p['dust']),
    }


def synthetic_coins(count):
    """Deterministic synthetic UTXOs for the large partition checks."""
    out = []
    for i in range(count):
        out.append({'outpoint': '%s:%d' % (sha256(b'lkms-utxo/%d' % i).hex(), i % 3),
                    'height': 1 + (i * 7919) % 5000, 'value': 100000000 + i,
                    'form': 'uncompressed' if i % 5 == 0 else 'compressed'})
    return sorted(out, key=coin_order)


def group_id(outpoints, root_hex):
    """SHA256(sorted outpoints, 36-byte wire form each || migration root), hex."""
    data = b''
    for op in sorted(outpoints, key=outpoint_sort_key):
        txid, n = outpoint_sort_key(op)
        data += bytes.fromhex(txid)[::-1] + n.to_bytes(4, 'little')
    return sha256(data + bytes.fromhex(root_hex)).hex()


# --- the file ----------------------------------------------------------------

def compute(doc):
    version = doc['network']['p2pkh_version']
    keyinfo = {name: key_identity(k['seed'], version) for name, k in doc['keys'].items()}
    keys_out = {name: dict(seed=doc['keys'][name]['seed'], **info) for name, info in keyinfo.items()}
    cases = []
    for case in doc['cases']:
        keys = [key_report(case, k, version, keyinfo) for k in case['keys']]
        coverage = combine({k['coverage_status'] for k in keys}, ['unknown', 'incomplete', 'complete'])
        exposure = combine({k['exposure_status'] for k in keys}, ['known_exposed', 'unknown', 'no_known_exposure'])
        summary, batches = summarize(case, keys, coverage, exposure)
        exp = {'keys': keys, 'coverage_status': coverage, 'exposure_status': exposure, 'summary': summary}
        if case.get('group'):
            exp['batches'] = [{'plan_id': b['plan_id'], 'chosen_funding': b['chosen'], 'funded': b['funded'],
                               'mature': b['mature'], 'ready': b['ready'], 'fee': b['fee']} for b in batches]
        el = eligible(case)
        exp['eligible'] = [u['outpoint'] for u in el]
        if 'batch_params' in case:
            p = doc['batch_params'][case['batch_params']]
            exp['partition'] = [batch_json(c, s, p) for c, s in plan_batches(el, p)]
        cases.append(exp)
    synth = []
    for s in doc['synthetic_partitions']:
        p = doc['batch_params'][s['batch_params']]
        parts = plan_batches(synthetic_coins(s['count']), p)
        synth.append({'batch_sizes': [len(c) for c, _ in parts],
                      'first_batch_weight': batch_weight(parts[0][1], p),
                      'last_batch_first_outpoint': parts[-1][0][0]['outpoint']})
    ids = [group_id(g['outpoints'], g['migration_root']) for g in doc['group_ids']]
    return keys_out, cases, synth, ids


def main():
    doc = json.loads(FILE.read_text())
    keys_out, cases, synth, ids = compute(doc)
    if '--write' in sys.argv:
        doc['keys'] = keys_out
        for case, exp in zip(doc['cases'], cases):
            case['expected'] = exp
        for s, exp in zip(doc['synthetic_partitions'], synth):
            s['expected'] = exp
        for g, exp in zip(doc['group_ids'], ids):
            g['expected'] = exp
        FILE.write_text(json.dumps(doc, indent=1, sort_keys=False) + '\n')
        print('wrote', FILE.name, len(cases), 'cases')
        return
    bad = 0
    for name, info in keys_out.items():
        if doc['keys'][name] != info:
            print('FAIL key', name)
            bad += 1
    for case, exp in zip(doc['cases'], cases):
        if case.get('expected') != exp:
            print('FAIL case', case['name'])
            bad += 1
    for s, exp in zip(doc['synthetic_partitions'], synth):
        if s.get('expected') != exp:
            print('FAIL synthetic', s['count'])
            bad += 1
    for g, exp in zip(doc['group_ids'], ids):
        if g.get('expected') != exp:
            print('FAIL group id', exp)
            bad += 1
    if bad:
        sys.exit(1)
    print('PASS coverage', len(cases), 'cases,', len(synth), 'synthetic partitions,', len(ids), 'group ids')


if __name__ == '__main__':
    main()
