"""Disposable legacy regtest signer. One live local journal per fresh test seed.

The reference crypto is not constant time. Neither SQLite nor this MAC protects
against replacing the whole journal with an old valid snapshot. After loss or
possible rollback use recover() only. Never clone a live signer.
"""
import hmac
import os
from contextlib import closing
from pathlib import Path
import sqlite3

from .p2mr import SPEND_CONTEXT, SUITE_S
from .shrincs_reference import shrincs_keygen, shrincs_sign, shrincs_verify


class LegacySigner:
    suite = SUITE_S
    SHAPE = bytes([0, 8])  # unbalanced FXMSS, nine one-time leaves
    LIMIT = 9

    def __init__(self, seed, expected_pk, journal=None):
        if not isinstance(seed, bytes) or len(seed) != 48:
            raise ValueError("expected a 48-byte test seed")
        self._sk, self.pk = shrincs_keygen(seed, self.SHAPE)
        if expected_pk is not None and self.pk != expected_pk:
            raise ValueError("backup key mismatch")
        self._journal = Path(journal).absolute() if journal is not None else None
        self._auth = hmac.digest(seed, b"DogePQ/RegtestJournal/v1", "sha256")

    @classmethod
    def create(cls, path):
        # No caller-provided seed on the only path that initializes a counter.
        seed = os.urandom(48)
        signer = cls(seed, None, path)
        os.close(os.open(signer._journal, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        with closing(signer._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "pk BLOB NOT NULL, counter INTEGER NOT NULL, mac BLOB NOT NULL)")
            db.execute("INSERT INTO state VALUES(1, ?, 0, ?)", (signer.pk, signer._mac(0)))
            db.commit()
        return signer, seed

    @classmethod
    def resume(cls, path, seed, expected_pk):
        # Only for a known-current live database, never for a restored copy.
        if not isinstance(expected_pk, bytes) or len(expected_pk) != 48:
            raise ValueError("expected public key required")
        signer = cls(seed, expected_pk, path)
        signer.position()
        return signer

    @classmethod
    def recover(cls, seed, expected_pk):
        # Seed backups deliberately contain no counter and cannot start one.
        if not isinstance(expected_pk, bytes) or len(expected_pk) != 48:
            raise ValueError("expected public key required")
        return cls(seed, expected_pk)

    def _connect(self):
        if self._journal is None:
            raise ValueError("stateless recovery has no journal")
        db = sqlite3.connect(self._journal.as_uri() + "?mode=rw", uri=True,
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

    def _mac(self, counter):
        return hmac.digest(self._auth, self.pk + self.SHAPE + bytes([counter]), "sha256")

    def _read(self, db):
        rows = db.execute("SELECT id, pk, counter, mac FROM state").fetchall()
        if len(rows) != 1:
            raise ValueError("missing or ambiguous signer state")
        key, pk, counter, mac = rows[0]
        if (key != 1 or pk != self.pk or type(counter) is not int or
                not 0 <= counter <= self.LIMIT or not isinstance(mac, bytes) or
                not hmac.compare_digest(mac, self._mac(counter))):
            raise ValueError("invalid signer state")
        return counter

    def position(self):
        with closing(self._connect()) as db:
            return self._read(db)

    def _reserve(self, retire=False):
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            current = self._read(db)
            if current == self.LIMIT:
                return None
            new = self.LIMIT if retire else current + 1
            row = db.execute("UPDATE state SET counter=?, mac=? WHERE id=1 AND counter=?",
                             (new, self._mac(new), current))
            if row.rowcount != 1 or self._read(db) != new:
                raise ValueError("reservation failed")
            db.commit()
            return None if retire else current

    def retire_stateful(self):
        """Permanently exhaust the live counter before switching to recovery."""
        self._reserve(retire=True)

    def _sign(self, msg, spend):
        if not isinstance(msg, bytes) or len(msg) != 32:
            raise ValueError("expected verified 32-byte message")
        index = self._reserve() if spend and self._journal is not None else None
        # No exception after this point can make a reserved index available again.
        sig = shrincs_sign(msg, SPEND_CONTEXT, self._sk, index, None)
        if (not isinstance(sig, bytes) or not sig or (sig[0] == 255) != (index is None)
                or not shrincs_verify(msg, sig, SPEND_CONTEXT, self.pk)):
            raise ValueError("invalid SHRINCS result")
        return sig

    def sign_registration(self, challenge):
        return self._sign(challenge, False)

    def sign(self, msg):
        """Called only after independently reconstructing the spend message."""
        return self._sign(msg, True)
