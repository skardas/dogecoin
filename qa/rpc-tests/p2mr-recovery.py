#!/usr/bin/env python3
"""Disposable recovery drill. The in-memory journal models ordering, not durable storage."""
import hashlib
from test_framework.p2mr import (SUITE_S, SPEND_CONTEXT, POP_CONTEXT, branch,
                                 leaf_body, leaf_hash, key_commitment, sign_message)
from test_framework.shrincs_reference import shrincs_keygen, shrincs_sign, shrincs_verify


def require(value):
    if not value:
        raise ValueError("recovery drill failed")


class Journal:
    def __init__(self, slots):
        self.slots = slots
        self.next_slot = 0
        self.stateless_only = False
        self.retired = False

    def reserve(self, purpose):
        if self.retired:
            raise ValueError("retired")
        if purpose not in (SPEND_CONTEXT, POP_CONTEXT):
            raise ValueError("unknown purpose")
        if purpose == POP_CONTEXT or self.stateless_only or self.next_slot == self.slots:
            return None
        counter = self.next_slot
        self.next_slot += 1
        return counter


def main():
    journal = Journal(3)
    require(journal.reserve(SPEND_CONTEXT) == 0)  # simulated crash after reservation
    require(journal.reserve(SPEND_CONTEXT) == 1)  # failed broadcast
    require(journal.reserve(POP_CONTEXT) is None)
    require(journal.reserve(SPEND_CONTEXT) == 2)  # replacement
    require(journal.reserve(SPEND_CONTEXT) is None)
    journal.retired = True
    try:
        journal.reserve(POP_CONTEXT)
    except ValueError as err:
        require(str(err) == "retired")
    else:
        raise ValueError("retired key reused")

    seed = hashlib.sha384(b"disposable P1 recovery drill").digest()
    shape = bytes([0, 8])
    sk, pk = shrincs_keygen(seed, shape)
    sibling = hashlib.sha256(b"other leaf fixture").digest()
    root = branch(leaf_hash(leaf_body([(SUITE_S, pk)])), sibling)
    backup = (seed, shape, sibling, root)
    journal = Journal(9)
    msg = sign_message(SUITE_S, key_commitment(SUITE_S, pk), bytes(32))
    old = shrincs_sign(msg, SPEND_CONTEXT, sk, journal.reserve(SPEND_CONTEXT), None)
    require(shrincs_verify(msg, old, SPEND_CONTEXT, pk))
    del sk, pk, journal

    seed, shape, sibling, expected = backup
    sk, pk = shrincs_keygen(seed, shape)
    leaf = leaf_hash(leaf_body([(SUITE_S, pk)]))
    require(branch(leaf, sibling) == expected)
    require(branch(leaf, bytes(32)) != expected)
    restored = Journal(9)
    restored.stateless_only = True
    index = restored.reserve(SPEND_CONTEXT)
    require(index is None)
    fresh = sign_message(SUITE_S, key_commitment(SUITE_S, pk), bytes([1])*32)
    sig = shrincs_sign(fresh, SPEND_CONTEXT, sk, index, bytes(16))
    require(sig[0] == 255 and shrincs_verify(fresh, sig, SPEND_CONTEXT, pk))
    require(not shrincs_verify(fresh, sig, POP_CONTEXT, pk))
    print("Recovery model passed reservation, exhaustion, retirement, root reconstruction and stateless restore")


if __name__ == "__main__":
    main()
