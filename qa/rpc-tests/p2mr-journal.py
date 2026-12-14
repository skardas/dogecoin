#!/usr/bin/env python3
"""Crash, contention, signing failure and recovery drills for disposable P4 keys."""
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
from unittest.mock import patch

from test_framework.legacy_signer import LegacySigner
from test_framework.p2mr import SPEND_CONTEXT
from test_framework.shrincs_reference import shrincs_verify


def crash_after_commit(signer):
    if signer._reserve() == 0:
        os._exit(42)


def reserve(signer):
    return signer._reserve()


def rejects(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError("unexpected success")


def run(directory):
    path = directory / "live.sqlite"
    signer, seed = LegacySigner.create(path)
    pk = signer.pk
    assert path.stat().st_mode & 0o777 == 0o600
    rejects(FileExistsError, LegacySigner.create, path)
    rejects(ValueError, LegacySigner.recover, seed, bytes(48))
    rejects(ValueError, LegacySigner.resume, path, seed, None)
    rejects(ValueError, signer.sign, b"short")
    assert signer.position() == 0
    ctx = multiprocessing.get_context("spawn")
    child = ctx.Process(target=crash_after_commit, args=(signer,))
    child.start()
    child.join(30)
    assert child.exitcode == 42
    live = LegacySigner.resume(path, seed, pk)
    assert live.position() == 1
    with patch("test_framework.legacy_signer.shrincs_sign", side_effect=RuntimeError("failed")):
        rejects(RuntimeError, live.sign, bytes(32))
    assert signer.position() == 2
    sig = live.sign(bytes(32))
    assert sig[0] != 255 and shrincs_verify(bytes(32), sig, SPEND_CONTEXT, pk)
    assert signer.position() == 3
    # A retry, even for identical bytes, must consume another leaf.
    retry = signer.sign(bytes(32))
    assert retry != sig and retry[0] != 255 and live.position() == 4
    with ctx.Pool(4) as pool:
        results = pool.map(reserve, [signer] * 12, chunksize=1)
    assert sorted(i for i in results if i is not None) == list(range(4, 9))
    assert results.count(None) == 7 and live.position() == 9
    fallback = live.sign(bytes([1])*32)
    assert fallback[0] == 255
    assert LegacySigner.resume(path, seed, pk).position() == 9
    print("Crash, failed signing, concurrent reservations and exhaustion passed")

    other = directory / "other.sqlite"
    second, _ = LegacySigner.create(other)
    rejects(ValueError, LegacySigner.resume, other, seed, pk)
    db = sqlite3.connect(other)
    try:
        db.execute("CREATE TRIGGER refuse BEFORE UPDATE ON state BEGIN SELECT RAISE(ABORT,'fail'); END")
        db.commit()
        with patch("test_framework.legacy_signer.shrincs_sign") as crypto:
            rejects(sqlite3.DatabaseError, second.sign, bytes(32))
            crypto.assert_not_called()
        assert second.position() == 0
        db.execute("DROP TRIGGER refuse")
        db.commit()
        second.retire_stateful()
        assert second.position() == 9 and second._reserve() is None
        db.execute("UPDATE state SET counter=0")
        db.commit()
        rejects(ValueError, second.sign, bytes(32))
        db.execute("DELETE FROM state")
        db.commit()
        rejects(ValueError, second.sign, bytes(32))
    finally:
        db.close()
    path.unlink()
    rejects(sqlite3.OperationalError, signer.sign, bytes(32))
    assert not path.exists()
    restored = LegacySigner.recover(seed, pk)
    rejects(ValueError, restored._reserve)
    assert restored.sign(bytes([2])*32)[0] == 255
    assert not path.exists()
    print("Write failure, retirement, corruption, missing state and stateless recovery passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
