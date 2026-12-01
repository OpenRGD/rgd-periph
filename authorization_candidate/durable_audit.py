"""C.2 local SQLite audit/receipt ledger for source labs, never a service.

One explicit private directory, one writer; no authority issuance or host calls.
Checksums detect inconsistent stored data, not a hostile owner or rollback.
"""
from copy import deepcopy
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
from uuid import uuid4

from .audit_contract import ReplayDenied, binding, validate_event
from .evaluate import UUID, valid_token
from .transport import ReviewError, remaining

VERSION = "openrgd.periph.audit-ledger.v0.1-candidate"
DB = "audit.sqlite3"
LOCK = "owner.lock"
MAX_EVENTS = 4096
MAX_BYTES = 32 * 1024 * 1024
MAX_EVENT_BYTES = 2048


class LedgerError(ReviewError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def _private_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise LedgerError("unsafe_audit_file")
    return info.st_dev, info.st_ino


def _directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise LedgerError("unsafe_audit_directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _connect(path):
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=0,
                         isolation_level=None, check_same_thread=False)
    try:
        db.execute("PRAGMA trusted_schema=OFF")
        if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
            raise LedgerError("audit_journal_mode")
        db.execute("PRAGMA synchronous=EXTRA")
        if db.execute("PRAGMA synchronous").fetchone()[0] != 3:
            raise LedgerError("audit_durability_profile")
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        if db.execute("PRAGMA page_count").fetchone()[0] * page_size > MAX_BYTES:
            raise LedgerError("audit_size_limit")
        db.execute("PRAGMA max_page_count=" + str(MAX_BYTES // page_size))
        return db
    except BaseException:
        db.close()
        raise


def _row_digest(seq, recorded_at, event, previous):
    return digest({"seq": seq, "recorded_at": recorded_at,
                   "event": event, "previous": previous})


class DurableAuditLedger:
    """Explicit initialization, bounded append-only logical events, no eviction.

    Receipt consumption is the committed admission event itself; derived
    indexes are reconstructed and checked from the full chain at reopen.
    """
    @classmethod
    def initialize(cls, path, capacity=MAX_EVENTS):
        if type(capacity) is not int or not 3 <= capacity <= MAX_EVENTS:
            raise LedgerError("invalid_audit_capacity")
        path = Path(path).absolute()
        path.mkdir(mode=0o700)
        directory = _directory(path)
        lock = None
        db = None
        try:
            lock = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600, dir_fd=directory)
            os.fchmod(lock, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.fsync(lock)
            fd = os.open(DB, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            try:
                os.fchmod(fd, 0o600)
                os.fsync(fd)
            finally:
                os.close(fd)
            db = _connect(path / DB)
            header = {"version": VERSION, "ledger_id": str(uuid4()), "capacity": capacity}
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE metadata (id INTEGER PRIMARY KEY CHECK(id=1), "
                       "header TEXT NOT NULL, head_seq INTEGER NOT NULL, head_hash TEXT NOT NULL)")
            db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, recorded_at TEXT NOT NULL, "
                       "payload TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL)")
            db.execute("INSERT INTO metadata VALUES (1, ?, 0, ?)", (canonical(header), digest(header)))
            db.commit()
            os.fsync(directory)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            if db is not None:
                db.close()
            if lock is not None:
                os.close(lock)
            os.close(directory)

    def __init__(self, path):
        self.path = Path(path).absolute()
        self._mutex = threading.Lock()
        self._dir = _directory(self.path)
        self._lock = None
        self._db = None
        self.healthy = False
        self._requests = {}
        self._receipts = set()
        self._reserved = 0
        try:
            self._lock = os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=self._dir)
            info = os.fstat(self._lock)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise LedgerError("unsafe_audit_lock")
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_inode = (info.st_dev, info.st_ino)
            self._inode = _private_file(self.path / DB)
            self._check_files()
            self._db = _connect(self.path / DB)
            self._load()
            self.healthy = True
        except BaseException:
            self.close()
            raise

    def _check_files(self):
        current = self.path.lstat()
        opened = os.fstat(self._dir)
        if ((current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                or current.st_uid != os.getuid() or stat.S_IMODE(current.st_mode) != 0o700
                or _private_file(self.path / DB) != self._inode
                or _private_file(self.path / LOCK) != self._lock_inode):
            raise LedgerError("audit_path_changed")
        if (self.path / DB).stat().st_size > MAX_BYTES:
            raise LedgerError("audit_size_limit")
        for child in self.path.iterdir():
            if child.name not in (DB, LOCK, DB + "-journal"):
                raise LedgerError("unexpected_audit_file")
            _private_file(child)
            if child.name == DB + "-journal" and child.stat().st_size > MAX_BYTES:
                raise LedgerError("audit_journal_size_limit")

    def _load(self):
        db = self._db
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise LedgerError("audit_database_corrupt")
        tables = db.execute("SELECT name, type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
        if set(tables) != {("metadata", "table"), ("events", "table")}:
            raise LedgerError("unknown_audit_database_schema")
        rows = db.execute("SELECT id, header, head_seq, head_hash FROM metadata").fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise LedgerError("invalid_audit_metadata")
        _, raw, head_seq, head_hash = rows[0]
        header = json.loads(raw)
        if (type(header) is not dict or set(header) != {"version", "ledger_id", "capacity"}
                or header["version"] != VERSION or not valid_token(header["ledger_id"], UUID)
                or type(header["capacity"]) is not int or not 3 <= header["capacity"] <= MAX_EVENTS
                or canonical(header) != raw or type(head_seq) is not int
                or not 0 <= head_seq <= header["capacity"]):
            raise LedgerError("invalid_audit_metadata")
        self.header = header
        self._seq = 0
        self._head = digest(header)
        for seq, recorded_at, payload, previous, actual in db.execute(
                "SELECT seq, recorded_at, payload, previous, hash FROM events ORDER BY seq"):
            if (seq != self._seq + 1 or seq > header["capacity"] or previous != self._head
                    or not isinstance(payload, str) or len(payload.encode("utf-8")) > MAX_EVENT_BYTES):
                raise LedgerError("invalid_audit_chain")
            event = validate_event(json.loads(payload))
            if (canonical(event) != payload or _row_digest(seq, recorded_at, event, previous) != actual
                    or not isinstance(recorded_at, str)):
                raise LedgerError("invalid_audit_digest")
            datetime.fromisoformat(recorded_at)
            effect = self._transition(event)
            self._apply(event, effect)
            self._seq, self._head = seq, actual
            if self._seq + self._reserved > header["capacity"]:
                raise LedgerError("audit_capacity_inconsistent")
        if self._seq != head_seq or self._head != head_hash:
            raise LedgerError("audit_checkpoint_mismatch")

    @staticmethod
    def _receipt(event):
        return event["authority_id"], event["receipt_id"]

    def _conflict(self, event):
        return (event["request_id"] in self._requests
                or self._receipt(event) in self._receipts)

    def _transition(self, event):
        """Validate phase and exact correlation without changing derived state."""
        phase, outcome = event["phase"], event["outcome"]
        if phase == "decision":
            if outcome == "admitted_read":
                if self._conflict(event):
                    raise LedgerError("duplicate_admission")
                return "pending", 2
            if outcome == "replay_denied" and not self._conflict(event):
                raise LedgerError("unfounded_replay")
            return None, 0
        prior = self._requests.get(event["request_id"])
        if prior is None or prior[0] != binding(event):
            raise LedgerError("audit_binding_mismatch")
        if phase == "result" and prior[1] == "pending":
            return ("awaiting_release", -1) if outcome == "observed" else ("terminal", -2)
        if phase == "release" and prior[1] == "awaiting_release":
            return "terminal", -1
        raise LedgerError("audit_phase_out_of_order")

    def _apply(self, event, effect):
        state, delta = effect
        if state is not None:
            self._requests[event["request_id"]] = (deepcopy(binding(event)), state)
            if state == "pending":
                self._receipts.add(self._receipt(event))
        self._reserved += delta

    def append(self, event, deadline):
        # Copy at boundary; only accepted closed metadata enters the ledger.
        event = validate_event(deepcopy(event))
        if event["outcome"] == "replay_denied":
            raise LedgerError("replay_event_internal_only")
        if not self._mutex.acquire(timeout=remaining(deadline)):
            raise TimeoutError("audit_lock_deadline")
        try:
            if not self.healthy:
                return False
            try:
                self._check_files()
            except Exception:
                self.healthy = False
                raise
            replay = event["outcome"] == "admitted_read" and self._conflict(event)
            if replay:
                event["outcome"] = "replay_denied"
            effect = self._transition(event)
            # Every admission reserves its result and release slots. No eviction.
            if self._seq + 1 + self._reserved + effect[1] > self.header["capacity"]:
                return False
            payload = canonical(event)
            if len(payload.encode("ascii")) > MAX_EVENT_BYTES:
                return False
            remaining(deadline)
            seq = self._seq + 1
            recorded_at = datetime.now(timezone.utc).isoformat()
            actual = _row_digest(seq, recorded_at, event, self._head)
            db = self._db
            try:
                db.execute("BEGIN IMMEDIATE")
                persisted = db.execute("SELECT head_seq, head_hash FROM metadata WHERE id=1").fetchone()
                if persisted != (self._seq, self._head):
                    raise LedgerError("audit_head_changed")
                db.execute("INSERT INTO events VALUES (?, ?, ?, ?, ?)",
                           (seq, recorded_at, payload, self._head, actual))
                db.execute("UPDATE metadata SET head_seq=?, head_hash=? WHERE id=1", (seq, actual))
                remaining(deadline)
                db.commit()
            except BaseException:
                # Unknown commit outcome must not lead to a second read in this process.
                self.healthy = False
                try:
                    db.rollback()
                except sqlite3.Error:
                    pass
                raise
            self._apply(event, effect)
            self._seq, self._head = seq, actual
            remaining(deadline)
            if replay:
                raise ReplayDenied("receipt_or_request_consumed")
            return True
        finally:
            self._mutex.release()

    def inspect(self):
        """Bounded private diagnostic. Not an external audit receipt or signature."""
        with self._mutex:
            if not self.healthy:
                raise LedgerError("audit_unavailable")
            self._check_files()
            events = [{"seq": seq, "recorded_at": at, "event": json.loads(payload),
                       "previous": prev, "sha256": sha}
                      for seq, at, payload, prev, sha in self._db.execute(
                          "SELECT seq, recorded_at, payload, previous, hash FROM events ORDER BY seq")]
            return {"header": deepcopy(self.header), "head_seq": self._seq,
                    "head_sha256": self._head, "reserved_slots": self._reserved,
                    "incomplete": {key: value[1] for key, value in self._requests.items()
                                   if value[1] != "terminal"},
                    "events": events, "grants_authority": False, "actuation_enabled": False}

    def close(self):
        with self._mutex:
            self.healthy = False
            if self._db is not None:
                self._db.close()
                self._db = None
            if self._lock is not None:
                os.close(self._lock)
                self._lock = None
            if self._dir is not None:
                os.close(self._dir)
                self._dir = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
