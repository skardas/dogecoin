#!/usr/bin/env python3
"""Crash, contention, signing failure and recovery drills for disposable P5 keys."""
import multiprocessing
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from unittest.mock import Mock, patch

from test_framework.legacy_signer import LegacySigner, TestCounterGuard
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


def rejects_before_signing(error, signer):
    guard = Mock()
    rejects(error, signer.sign, bytes(32), "prefer_stateful_if_safe", guard)
    guard.advance.assert_not_called()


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
        rejects_before_signing(ValueError, peer)
        rejects(ValueError, LegacySigner.resume, clone, checkpoint, seed, signer.pk)
        rejects(ValueError, LegacySigner.resume, journal, old, seed, signer.pk)
        saved = directory / "saved.sqlite"
        shutil.copyfile(journal, saved)
        signer.retire_stateful()
        shutil.copyfile(saved, journal)
        rejects_before_signing(ValueError, signer)
        checkpoint.unlink()
        rejects_before_signing(FileNotFoundError, signer)
        assert not checkpoint.exists()
        crypto.assert_not_called()

    split, backup = LegacySigner.create(directory / "split.sqlite", directory / "split-check.sqlite")
    child = ctx.Process(target=crash_between_commits, args=(split,))
    child.start()
    child.join(30)
    assert child.exitcode == 43
    with patch("test_framework.legacy_signer.shrincs_sign") as crypto:
        rejects_before_signing(ValueError, split)
        rejects(ValueError, split.retire_stateful)
        crypto.assert_not_called()
    assert LegacySigner.recover(backup, split.pk).sign(bytes(32))[0] == 255
    print("Shared checkpoint race, rollback, retirement, lost checkpoint and split commit passed")


def selection(directory):
    path, check = directory / "auto.sqlite", directory / "auto-check.sqlite"
    live, seed = LegacySigner.create(path, check)
    guard = TestCounterGuard(live.pk)
    auto = "prefer_stateful_if_safe"
    msg = bytes(32)
    assert live.sign_registration(msg)[0] == 255
    assert live.sign(msg, auto)[0] == 255  # two matching SQLite files alone are insufficient
    assert live.sign(msg, "stateless", guard)[0] == 255
    rejects(ValueError, live.sign, msg, "force_stateful", guard)
    assert live.position() == guard.next_index == 0
    saved = directory / "pair"
    saved.mkdir()
    for f in (path, check):
        shutil.copyfile(f, saved / f.name)
    sig = live.sign(msg, auto, guard)
    assert sig[0] != 255 and shrincs_verify(msg, sig, SPEND_CONTEXT, live.pk)
    assert live.position() == guard.next_index == 1
    rolled = LegacySigner.resume(saved / path.name, saved / check.name, seed, live.pk)
    with patch("test_framework.legacy_signer.shrincs_sign") as crypto:
        rejects(ValueError, rolled.sign, msg, auto, guard)
        crypto.assert_not_called()
    assert rolled.position() == 0 and guard.next_index == 1
    recovered = LegacySigner.recover(seed, live.pk)
    assert recovered.sign(msg, auto, guard)[0] == 255
    assert live.position() == guard.next_index == 1
    for _ in range(1, live.LIMIT):
        assert live.sign(msg, auto, guard)[0] != 255
    assert live.sign(msg, auto, guard)[0] == 255
    assert live.position() == guard.next_index == live.LIMIT
    retire, _ = LegacySigner.create(directory / "retire", directory / "retire-check")
    anchor = TestCounterGuard(retire.pk)
    retire.retire_stateful(anchor)
    assert retire.position() == anchor.next_index == retire.LIMIT
    assert retire.sign(msg, auto, anchor)[0] == 255
    print("Policy, missing guard, paired rollback, stateless restore and exhaustion passed")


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
    guard = TestCounterGuard(pk)
    assert guard.advance(pk, 0, 1)  # Simulate the slot burned by the crashed process.
    with patch("test_framework.legacy_signer.shrincs_sign", side_effect=RuntimeError("failed")):
        rejects(RuntimeError, live.sign, bytes(32), "prefer_stateful_if_safe", guard)
    assert signer.position() == 2
    sig = live.sign(bytes(32), "prefer_stateful_if_safe", guard)
    assert sig[0] != 255 and shrincs_verify(bytes(32), sig, SPEND_CONTEXT, pk)
    assert signer.position() == 3
    # A retry, even for identical bytes, must consume another leaf.
    retry = signer.sign(bytes(32), "prefer_stateful_if_safe", guard)
    assert retry != sig and retry[0] != 255 and live.position() == 4
    with ctx.Pool(4) as pool:
        results = pool.map(reserve, [signer] * 12, chunksize=1)
    assert sorted(i for i in results if i is not None) == list(range(4, 9))
    assert results.count(None) == 7 and live.position() == 9
    fallback = live.sign(bytes([1])*32, "prefer_stateful_if_safe", guard)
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
            rejects_before_signing(sqlite3.DatabaseError, second)
            crypto.assert_not_called()
        assert second.position() == 0
        db.execute("DROP TRIGGER refuse")
        db.commit()
        second.retire_stateful()
        assert second.position() == 9 and second._reserve() is None
        db.execute("UPDATE state SET counter=0")
        db.commit()
        rejects_before_signing(ValueError, second)
        db.execute("DELETE FROM state")
        db.commit()
        rejects_before_signing(ValueError, second)
    finally:
        db.close()
    path.unlink()
    rejects_before_signing(FileNotFoundError, signer)
    assert not path.exists()
    restored = LegacySigner.recover(seed, pk)
    rejects(ValueError, restored._reserve)
    assert restored.sign(bytes([2])*32)[0] == 255
    assert not path.exists()
    print("Write failure, retirement, corruption, missing state and stateless recovery passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        selection(Path(temp))
        run(Path(temp))
        rollback_drill(Path(temp))
