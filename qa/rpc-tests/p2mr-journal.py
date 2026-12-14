#!/usr/bin/env python3
"""Crash, contention, signing failure and recovery drills for disposable P5 keys."""
import multiprocessing
import os
from pathlib import Path
import shutil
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


def crash_between_commits(signer):
    class ExitAfterCommit(sqlite3.Connection):
        def commit(self):
            super().commit()
            os._exit(43)

    connect = sqlite3.connect
    with patch("sqlite3.connect", lambda *a, **kw: connect(*a, factory=ExitAfterCommit, **kw)):
        signer._reserve()


def race(signer):
    try:
        return signer._reserve()
    except ValueError as exc:
        if "counters disagree" not in str(exc):
            raise
        return "stale"


def rollback_drill(directory):
    journal = directory / "primary.sqlite"
    checkpoint = directory / "guard.sqlite"
    signer, seed = LegacySigner.create(journal, checkpoint)
    assert checkpoint.stat().st_mode & 0o777 == 0o600
    rejects(ValueError, LegacySigner.resume, journal, journal, seed, signer.pk)
    rejects(ValueError, LegacySigner.resume, checkpoint, journal, seed, signer.pk)
    old = directory / "old.sqlite"
    clone = directory / "clone.sqlite"
    shutil.copyfile(checkpoint, old)
    shutil.copyfile(journal, clone)
    peer = LegacySigner.resume(clone, checkpoint, seed, signer.pk)
    ctx = multiprocessing.get_context("spawn")
    with ctx.Pool(2) as pool:
        results = pool.map(race, [signer, peer], chunksize=1)
    assert results.count(0) == results.count("stale") == 1
    if results[0] == "stale":
        journal, clone = clone, journal
        signer, peer = peer, signer
    assert signer.position() == 1
    with patch("test_framework.legacy_signer.shrincs_sign") as crypto:
        rejects(ValueError, peer.sign, bytes(32))
        rejects(ValueError, LegacySigner.resume, clone, checkpoint, seed, signer.pk)
        rejects(ValueError, LegacySigner.resume, journal, old, seed, signer.pk)
        saved = directory / "saved.sqlite"
        shutil.copyfile(journal, saved)
        signer.retire_stateful()
        shutil.copyfile(saved, journal)
        rejects(ValueError, signer.sign, bytes(32))
        checkpoint.unlink()
        rejects(FileNotFoundError, signer.sign, bytes(32))
        assert not checkpoint.exists()
        crypto.assert_not_called()

    split, backup = LegacySigner.create(directory / "split.sqlite", directory / "split-check.sqlite")
    child = ctx.Process(target=crash_between_commits, args=(split,))
    child.start()
    child.join(30)
    assert child.exitcode == 43
    with patch("test_framework.legacy_signer.shrincs_sign") as crypto:
        rejects(ValueError, split.sign, bytes(32))
        rejects(ValueError, split.retire_stateful)
        crypto.assert_not_called()
    assert LegacySigner.recover(backup, split.pk).sign(bytes(32))[0] == 255
    print("Shared checkpoint race, rollback, retirement, lost checkpoint and split commit passed")


def run(directory):
    path = directory / "live.sqlite"
    check = directory / "checkpoint.sqlite"
    signer, seed = LegacySigner.create(path, check)
    pk = signer.pk
    assert path.stat().st_mode & 0o777 == 0o600
    rejects(FileExistsError, LegacySigner.create, path, check)
    rejects(ValueError, LegacySigner.recover, seed, bytes(48))
    rejects(ValueError, LegacySigner.resume, path, check, seed, None)
    rejects(ValueError, signer.sign, b"short")
    assert signer.position() == 0
    ctx = multiprocessing.get_context("spawn")
    child = ctx.Process(target=crash_after_commit, args=(signer,))
    child.start()
    child.join(30)
    assert child.exitcode == 42
    live = LegacySigner.resume(path, check, seed, pk)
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
    assert LegacySigner.resume(path, check, seed, pk).position() == 9
    print("Crash, failed signing, concurrent reservations and exhaustion passed")

    other = directory / "other.sqlite"
    guard = directory / "other-check.sqlite"
    second, _ = LegacySigner.create(other, guard)
    rejects(ValueError, LegacySigner.resume, other, guard, seed, pk)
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
    rejects(FileNotFoundError, signer.sign, bytes(32))
    assert not path.exists()
    restored = LegacySigner.recover(seed, pk)
    rejects(ValueError, restored._reserve)
    assert restored.sign(bytes([2])*32)[0] == 255
    assert not path.exists()
    print("Write failure, retirement, corruption, missing state and stateless recovery passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
        rollback_drill(Path(temp))
