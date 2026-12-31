#!/usr/bin/env python3
"""Replay a wallet corpus against a new, disposable regtest node."""
import argparse
import base64
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent
GENESIS = '3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5'
SCHEDULE = {'p2mr': {'p2mrheight':120}, 'pmkb': {'p2mrheight':120, 'pmkbheight':140},
            'pstb': {'p2mrheight':117, 'pstbcommitheight':118, 'pstbheight':130}}


def blockid(raw):
    return hashlib.sha256(hashlib.sha256(bytes.fromhex(raw[:160])).digest()).digest()[::-1].hex()


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class RPCError(Exception):
    pass


def run(args, directory):
    data = directory / 'data'
    data.mkdir()
    rpc, peer = port(), port()
    while rpc == peer:
        peer = port()
    address = '127.0.0.1:' + str(rpc)
    password = secrets.token_hex(24)
    auth = base64.b64encode(('vector:' + password).encode()).decode()
    def call(method, *params):
        conn = http.client.HTTPConnection(address, timeout=30)
        try:
            conn.request('POST', '/', json.dumps(dict(jsonrpc='1.0', id=1, method=method, params=params)),
                         {'Content-Type':'application/json', 'Authorization':'Basic ' + auth})
            reply = json.load(conn.getresponse())
            if reply.get('error'):
                raise RPCError(reply['error'])
            return reply['result']
        finally:
            conn.close()
    schedule = SCHEDULE[args.dip]
    flags = ['-%s=%d' % kv for kv in schedule.items()]
    env = dict(os.environ, HOME=str(directory))
    cmd = [str(args.binary.resolve())]
    if args.engine == 'go':
        conf = directory / 'dogecoinconf.json'
        conf.write_text(json.dumps(dict(network='regtest', datadir=str(data), rpc_user='vector',
            rpc_password=password, nowallet=True, nowebui=True, nobrowser=True, no_tls=True,
            mine=False, firewall='never', upnp='disable', update_check=False, dnsseed_lookup=False,
            fixedseeds=False, analytics_sidecar=False, p2p_connectivity='classic')))
        env['DOGECOINCONF'] = str(conf)
        cmd += ['node','-network','regtest','-datadir',str(data),'-rpc',address,'-port',str(peer),
                '-nowallet','-nowebui','-nobrowser','-notls','-mine=false','-dnsseed=false',
                '-firewall','never','-upnp','disable','-p2p','classic','-acceptnonstdtxn=false']
    else:
        cmd += ['-regtest','-server','-datadir='+str(data),'-rpcuser=vector','-rpcpassword='+password,
                '-rpcport='+str(rpc),'-txindex=1','-listen=0','-connect=0','-dnsseed=0','-discover=0','-acceptnonstdtxn=0']
    with open(directory/'output','w+') as log:
        proc = subprocess.Popen(cmd+flags, env=env, cwd=directory, stdout=log, stderr=log)
        try:
            for _ in range(300):
                try:
                    if call('getblockcount') == 0:
                        break
                except (RPCError, OSError, http.client.HTTPException):
                    pass
                if proc.poll() is not None:
                    log.seek(0)
                    raise RuntimeError(log.read()[-1500:])
                time.sleep(0.1)
            else:
                raise RuntimeError('RPC not ready')
            if call('getblockhash',0) != GENESIS:
                raise RuntimeError('wrong network')
            with gzip.open(ROOT/(args.dip+'.blocks.json.gz'),'rt') as f:
                corpus = json.load(f)
            wallet = json.loads((ROOT/(args.dip+'.json')).read_text())
            latest = max(int.from_bytes(bytes.fromhex(b[136:144]), 'little') for b in corpus['Blocks'])
            call('setmocktime', latest+600)
            tip = GENESIS
            count = 0
            for h, raw in enumerate(corpus['Blocks'],1):
                for case in corpus['Invalid']:
                    if case['height'] != h:
                        continue
                    try:
                        reason = call('submitblock',case['block'])
                    except RPCError as err:
                        if err.args[0]['code'] not in (-22,-25,-26):
                            raise
                        reason = err.args[0]['message']
                    if not reason or call('getbestblockhash') != tip:
                        raise RuntimeError((case['name'],reason,tip,call('getbestblockhash')))
                    if reason != case['reason'][args.engine]:
                        raise ValueError((case['name'],case['reason'][args.engine],reason))
                    print(h,case['name'],reason,flush=True)
                    count += 1
                for tx in wallet['transactions']:
                    if tx['height'] != h or 'pmkb' not in tx:
                        continue
                    record = tx['pmkb']
                    proof = call('getpmkbproof', record['carrier_txid'])
                    for selector in ({'vout':record['vout']}, {'record':record['C']}):
                        if call('getpmkbproof', record['carrier_txid'],selector) != proof:
                            raise ValueError('PMKB record selection failed')
                    if (proof['proof'] != record['proof'] or proof['record'] != record['C']
                            or proof['matures_at'] != h):
                        raise ValueError(('PMKB proof differs',tx['name']))
                    if call('sendrawtransaction',tx['raw']) != tx['txid'] or tx['txid'] not in call('getrawmempool'):
                        raise ValueError(('PMKB relay failed',tx['name']))
                reply = call('submitblock',raw)
                tip = blockid(raw)
                if reply is not None or call('getbestblockhash') != tip:
                    raise RuntimeError((h,tip,reply))
            if count != len(corpus['Invalid']):
                raise ValueError('missing negative case')
            call('invalidateblock',tip)
            if call('getbestblockhash') != blockid(corpus['Blocks'][-2]):
                raise ValueError('disconnect failed')
            call('reconsiderblock',tip)
            if call('getbestblockhash') != tip:
                raise ValueError('reconsider failed')
            if args.dip == 'pmkb':
                sweep = next(t for t in wallet['transactions'] if 'pmkb' in t)
                record = sweep['pmkb']
                anchor = blockid(corpus['Blocks'][record['record_height']-1])
                call('invalidateblock',anchor)
                if call('getbestblockhash') != blockid(corpus['Blocks'][record['record_height']-2]):
                    raise ValueError('carrier disconnect failed')
                try:
                    call('getpmkbproof',record['carrier_txid'])
                except RPCError as err:
                    if err.args[0]['code'] != -5:
                        raise
                else:
                    raise ValueError('proof served for disconnected carrier')
                call('reconsiderblock',anchor)
                if call('getbestblockhash') != tip:
                    raise ValueError('carrier reconsider failed')
                if call('getpmkbproof',record['carrier_txid'])['proof'] != record['proof']:
                    raise ValueError('proof unavailable after reconnect')
            print('PASS',args.dip,args.engine,h,'blocks',count,'rejects, reorg',tip)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dip', choices=SCHEDULE)
    parser.add_argument('engine', choices=['go','core'])
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    if args.dip == 'pstb':
        # pstb.json holds PSTB v2 sweeps (0x81, fixed payment). A PSTB v3
        # node rejects them. v3 has no signed chain corpus yet.
        raise SystemExit('pstb.json is a PSTB v2 chain. Replay it with the pstb / dip-pstb branches, not PSTB v3.')
    with tempfile.TemporaryDirectory() as d:
        run(args,Path(d))
