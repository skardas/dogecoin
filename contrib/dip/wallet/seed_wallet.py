#!/usr/bin/env python3
"""P2MR keys from a BIP39 mnemonic (DogePQ seed v1) on regtest: create a
seed, use keys past the first, then recover them into a fresh wallet.dat
from the mnemonic alone.

Usage: seed_wallet.py ./src/dogecoind"""
import sys, os
from decimal import Decimal
sys.path.insert(0, os.path.dirname(__file__))
from common import *

ABANDON = " ".join(["abandon"] * 11 + ["about"])

node = Node(sys.argv[1], ["-p2mrheight=120"])
node.start()
try:
    mine_to(node, 121)

    expect_error(lambda: node.setp2mrseed("abandon " * 11 + "abandon"), "checksum")
    expect_error(lambda: node.setp2mrseed("abandon " * 11 + "dogecoinx"), "Unknown seed word")
    created = node.setp2mrseed()
    words = created["mnemonic"]
    assert len(words.split()) == 24 and created["recovered"] == 0, created
    expect_error(lambda: node.setp2mrseed(), "already has a P2MR seed")

    keys = [node.getnewp2mraddress("B") for _ in range(4)]
    assert [k["seed_path"] for k in keys] == ["m/44'/3'/0'/5'/1'/0'/%d'" % i for i in range(4)], keys
    d = node.getnewp2mraddress("D")
    a = node.getnewp2mraddress("A")
    assert d["seed_path"] == "m/44'/3'/0'/5'/3'/0'/0'" and a["seed_path"] == "m/44'/3'/0'/5'/0'/0'/0'"

    # Fund B index 3 (indexes 0-2 stay unused), D and A.
    fund(node, {keys[3]["address"]: Decimal("20"), d["address"]: Decimal("7"), a["address"]: Decimal("3")})
    node.generate(1)
    # sendp2mr change goes to B/change/0.
    sent = node.sendp2mr({node.getnewaddress(): Decimal("5")})
    node.generate(1)
    change = [e for e in node.listp2mraddresses() if e["purpose"] == "change"]
    assert [e["seed_path"] for e in change] == ["m/44'/3'/0'/5'/1'/1'/0'"], change
    before = sorted((u["txid"], u["vout"], u["amount"]) for u in node.listp2mrunspent())
    assert len(before) == 3, before
    roots = {e["root"] for e in node.listp2mraddresses()}
    node.stop()

    # Recover into a fresh wallet on the same chain from the words alone.
    node.start(["-wallet=recovered.dat"])
    assert node.listp2mraddresses() == []
    rec = node.setp2mrseed(words, "", {"gap": 5})
    assert rec["next"]["B/receive"] == 4 and rec["next"]["B/change"] == 1, rec
    assert rec["next"]["D/receive"] == 1 and rec["next"]["A/receive"] == 1 and "C/receive" not in rec["next"], rec
    after = sorted((u["txid"], u["vout"], u["amount"]) for u in node.listp2mrunspent())
    assert after == before, (after, before)
    assert roots <= {e["root"] for e in node.listp2mraddresses()}
    # Recovered and look-ahead keys are stateless. PSTB builds derive the PSTB
    # migration keys too (gap 5), so coins moved by a sweep are found again;
    # P2MR-only builds do not.
    listed = node.listp2mraddresses()
    assert not [e for e in listed if e["stateful"]], listed
    pstb = "listpstbplans" in node.help()
    assert len([e for e in listed if e["purpose"] == "pstb-migration"]) == (5 if pstb else 0), listed
    # The next address continues after the recovered ones.
    assert node.getnewp2mraddress("B")["seed_path"] == "m/44'/3'/0'/5'/1'/0'/4'"
    # A stateful key never reuses a recovered or look-ahead index (0-8 here):
    # the original wallet may have signed with it statefully.
    st = node.getnewp2mraddress("B", {"stateful": True})
    assert st["seed_path"] == "m/44'/3'/0'/5'/1'/0'/9'" and st["stateful_remaining"] == 9, st
    # Stateless keys go on at 5 and skip the stateful index 9.
    paths = [node.getnewp2mraddress("B")["seed_path"] for _ in range(5)]
    assert paths == ["m/44'/3'/0'/5'/1'/0'/%d'" % i for i in (5, 6, 7, 8, 10)], paths
    assert node.getnewp2mraddress("B", {"stateful": True})["seed_path"] == "m/44'/3'/0'/5'/1'/0'/11'"
    # Recovered coins are spendable.
    spend = node.sendp2mr({node.getnewaddress(): Decimal("1")})
    node.generate(1)
    assert node.gettransaction(spend["txid"])["confirmations"] == 1
    node.stop()

    # Shared vector with DogeGo: the first policy A key of "abandon ... about".
    node.start(["-wallet=vector.dat"])
    node.setp2mrseed(ABANDON, "", {"rescan": False})
    assert node.getnewp2mraddress("A")["root"] == "6869cd2c305de5ad8d58e6bac86270d4d7113c4a0b884538f5b1801de829e669"
    assert node.getnewp2mraddress("D")["root"] == "8849ffb9a7551832779a6f067619074d79a41d66a2d66c0b705ae3e36688ca01"
    # A seed in an encrypted wallet follows walletlock.
    node.encryptwallet("pw")
    node.proc.wait(timeout=120)
    node.start(["-wallet=vector.dat"])
    expect_error(lambda: node.getnewp2mraddress("B"), "")
    node.walletpassphrase("pw", 60)
    assert node.getnewp2mraddress("B")["root"] == "3f30f79d5ebb1b6cfed5fffe6e75583b96ad7fd37ff355883d69708383e96c41"
    print("PASS seed wallet", node.getblockcount())
finally:
    node.stop()
