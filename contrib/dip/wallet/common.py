import base64, http.client, json, os, shutil, subprocess, tempfile, time
from decimal import Decimal

class RPCError(Exception):
    pass

class Node:
    def __init__(self, binary, args, datadir=None, port=19443):
        self.binary, self.args, self.port = binary, args, port
        self.datadir = datadir or tempfile.mkdtemp(prefix="dipw-")
        self.proc = None

    def start(self, extra=()):
        cmd = [self.binary, "-regtest", "-datadir=" + self.datadir, "-rpcuser=u", "-rpcpassword=p",
               "-rpcport=%d" % self.port, "-port=%d" % (self.port + 1), "-listen=0", "-server",
               "-printtoconsole=0", "-keypool=5"] + list(self.args) + list(extra)
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(300):
            try:
                self.call("getblockcount")
                return
            except (ConnectionError, OSError, RPCError):
                if self.proc.poll() is not None:
                    raise RuntimeError("node exited: " + self.proc.stderr.read().decode())
                time.sleep(0.2)
        raise RuntimeError("node did not start")

    def stop(self):
        try:
            self.call("stop")
        except Exception:
            pass
        if self.proc:
            self.proc.wait(timeout=120)
            self.proc = None

    def call(self, method, *params):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        auth = base64.b64encode(b"u:p").decode()
        body = json.dumps({"id": 1, "method": method, "params": list(params)}, default=str)
        conn.request("POST", "/", body, {"Authorization": "Basic " + auth})
        resp = json.loads(conn.getresponse().read(), parse_float=Decimal)
        if resp.get("error"):
            raise RPCError("%s: %s" % (method, resp["error"]))
        return resp["result"]

    def __getattr__(self, name):
        return lambda *p: self.call(name, *p)

def expect_error(fn, text):
    try:
        fn()
    except RPCError as e:
        assert text in str(e), str(e)
        return str(e)
    raise AssertionError("expected error: " + text)

def mine_to(node, height, addr=None):
    addr = addr or node.getnewaddress()
    while node.getblockcount() < height:
        node.generatetoaddress(min(50, height - node.getblockcount()), addr)

def fund(node, outputs):
    """Fund `outputs` (dict address -> amount) from the legacy wallet."""
    raw = node.createrawtransaction([], outputs)
    funded = node.fundrawtransaction(raw)["hex"]
    signed = node.signrawtransaction(funded)
    assert signed["complete"], signed
    return node.sendrawtransaction(signed["hex"])
