"""Disposable regtest signer. Keep the checkpoint outside journal backups.

One current shared checkpoint per key. Replacing both files with valid old
copies defeats this test fixture. After uncertainty use recover() only.
"""
import hmac
import os
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from .p2mr import SPEND_CONTEXT, SUITE_S
from .shrincs_reference import shrincs_keygen, shrincs_sign, shrincs_verify


class TestCounterGuard:
    """Simulate an independent monotonic store in one regtest process only.

    Never provision this from an existing seed, wallet or SQLite snapshot.
    A real signer needs protected, durable, per-key compare-and-advance.
    """
    def __init__(self, fresh_pk):
        self.pk = fresh_pk
        self.next_index = 0

    def advance(self, pk, expected, new):
        if pk != self.pk or expected != self.next_index or new <= expected:
            return False
        self.next_index = new
        return True


class LegacySigner:
    suite = SUITE_S
    SHAPE = bytes([0, 8])  # unbalanced FXMSS, nine one-time leaves
    LIMIT = 9

    def __init__(self, seed, expected_pk, journal=None, checkpoint=None):
        if not isinstance(seed, bytes) or len(seed) != 48:
            raise ValueError("expected a 48-byte test seed")
        self._sk, self.pk = shrincs_keygen(seed, self.SHAPE)
        if expected_pk is not None and self.pk != expected_pk:
            raise ValueError("backup key mismatch")
        self._journal = Path(journal).absolute() if journal is not None else None
        self._checkpoint = Path(checkpoint).absolute() if checkpoint is not None else None
        if (journal is None) != (checkpoint is None):
            raise ValueError("both signer stores required")
        self._auth = hmac.digest(seed, b"DogePQ/LegacyJournal/v1", "sha256")

    @classmethod
    def create(cls, path, checkpoint):
        # Partial initialization is unusable. Never initialize from a backup.
        seed = os.urandom(48)
        signer = cls(seed, None, path, checkpoint)
        for store, role in ((signer._checkpoint, b"C"), (signer._journal, b"J")):
            os.close(os.open(store, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            with closing(signer._connect(store)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), "
                           "pk BLOB NOT NULL, counter INTEGER NOT NULL, mac BLOB NOT NULL)")
                db.execute("INSERT INTO state VALUES(1, ?, 0, ?)", (signer.pk, signer._mac(role, 0)))
                db.commit()
        return signer, seed

    @classmethod
    def resume(cls, path, checkpoint, seed, expected_pk):
        # Only for a known-current live database, never for a restored copy.
        if not isinstance(expected_pk, bytes) or len(expected_pk) != 48:
            raise ValueError("expected public key required")
        signer = cls(seed, expected_pk, path, checkpoint)
        signer.position()
        return signer

    @classmethod
    def recover(cls, seed, expected_pk):
        # Seed backups deliberately contain no counter and cannot start one.
        if not isinstance(expected_pk, bytes) or len(expected_pk) != 48:
            raise ValueError("expected public key required")
        return cls(seed, expected_pk)

    def _connect(self, store):
        if store is None:
            raise ValueError("stateless recovery has no journal")
        db = sqlite3.connect(store.as_uri() + "?mode=rw", uri=True,
                             timeout=15, isolation_level=None)
        try:
            # EXTRA requests a directory sync after unlinking the rollback
            # journal. Refuse backends that silently ignore the requested mode.
            db.execute("PRAGMA synchronous=EXTRA")
            if db.execute("PRAGMA synchronous").fetchone()[0] != 3:
                raise ValueError("durable journal synchronization unavailable")
            if db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise ValueError("unexpected journal mode")
            return db
        except BaseException:
            db.close()
            raise

    def _mac(self, role, counter):
        return hmac.digest(self._auth, role + self.pk + self.SHAPE + bytes([counter]), "sha256")

    def _read(self, db, role):
        rows = db.execute("SELECT id, pk, counter, mac FROM state").fetchall()
        if len(rows) != 1:
            raise ValueError("missing or ambiguous signer state")
        key, pk, counter, mac = rows[0]
        if (key != 1 or pk != self.pk or type(counter) is not int or
                not 0 <= counter <= self.LIMIT or not isinstance(mac, bytes) or
                not hmac.compare_digest(mac, self._mac(role, counter))):
            raise ValueError("invalid signer state")
        return counter

    @contextmanager
    def _locked(self):
        # Serialize even different journal copies against one checkpoint.
        if self._journal is None or self._journal.samefile(self._checkpoint):
            raise ValueError("two distinct live stores required")
        with closing(self._connect(self._checkpoint)) as checkpoint:
            checkpoint.execute("BEGIN IMMEDIATE")
            with closing(self._connect(self._journal)) as journal:
                journal.execute("BEGIN IMMEDIATE")
                current = self._read(journal, b"J")
                if current != self._read(checkpoint, b"C"):
                    raise ValueError("signer counters disagree, use stateless recovery")
                yield journal, checkpoint, current

    def position(self):
        with self._locked() as (_, _, current):
            return current

    def _reserve(self, retire=False, guard=None):
        with self._locked() as (journal, checkpoint, current):
            if current == self.LIMIT:
                return None
            new = self.LIMIT if retire else current + 1
            for db, role in ((journal, b"J"), (checkpoint, b"C")):
                row = db.execute("UPDATE state SET counter=?, mac=? WHERE id=1 AND counter=?",
                                 (new, self._mac(role, new), current))
                if row.rowcount != 1 or self._read(db, role) != new:
                    raise ValueError("reservation failed")
            # A failed local commit after this step may burn a slot. Never
            # rewind the guard or synchronize disagreeing stores.
            if guard is not None and guard.advance(self.pk, current, new) is not True:
                raise ValueError("counter freshness unknown, recover statelessly")
            # Deliberately separate commits. A crash between them stops future
            # reservations on this pair. Never automatically repair a mismatch.
            journal.commit()
            checkpoint.commit()
            return None if retire else current

    def retire_stateful(self, guard=None):
        """Permanently exhaust the live counter before switching to recovery."""
        self._reserve(retire=True, guard=guard)

    def _sign(self, msg, guard=None):
        if not isinstance(msg, bytes) or len(msg) != 32:
            raise ValueError("expected verified 32-byte message")
        index = self._reserve(guard=guard) if guard is not None and self._journal is not None else None
        # No exception after this point can make a reserved index available again.
        sig = shrincs_sign(msg, SPEND_CONTEXT, self._sk, index, None)
        if (not isinstance(sig, bytes) or not sig or (sig[0] == 255) != (index is None)
                or not shrincs_verify(msg, sig, SPEND_CONTEXT, self.pk)):
            raise ValueError("invalid SHRINCS result")
        return sig

    def sign_registration(self, challenge):
        return self._sign(challenge)

    def sign(self, msg, policy="stateless", guard=None):
        """The wallet may restrict signing. Only the signer supplies a guard.

        No guard, no journal (including recovery), or no remaining slots
        means stateless. A failed reservation aborts this attempt. Recover
        explicitly with the verified seed rather than retrying either file.
        """
        if policy not in ("stateless", "prefer_stateful_if_safe"):
            raise ValueError("unknown SHRINCS signing policy")
        prefer = policy == "prefer_stateful_if_safe" and guard is not None
        return self._sign(msg, guard if prefer else None)
