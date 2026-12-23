"""C.4A private durable revocation checkpoint and restart fence (source lab).

No issuer, wire credentials, production daemon, host operations or reset API.
A trusted external adapter must freshly verify the cumulative checkpoint.
Local persistence detects inconsistency, not hostile owner/whole-state rollback.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
import fcntl
from functools import lru_cache
import json
import os
from pathlib import Path
import secrets
import stat
import threading
from typing import Protocol
from uuid import uuid4

from jsonschema import Draft202012Validator

from . import atomic_boundary as a
from . import transport as t
from .durable_audit import canonical, digest, DurableAuditLedger
from .evaluate import UUID, SCOPE_ID, exact_int, valid_token

VERSION = "openrgd.periph.revocation-store.v0.1-candidate"
CHECKPOINT = "openrgd.periph.revocation-checkpoint.v0.1-candidate"
STATE = "revocations.json"
LOCK = "owner.lock"
MAX_BYTES = 128 * 1024
MAX_DENIALS = 256


class RevocationError(t.ReviewError):
    pass


@dataclass(frozen=True)
class Binding:
    authority_id: str
    lineage_id: str
    host_id: str
    audience: str
    audit_ledger_id: str

    def record(self):
        if (not valid_token(self.authority_id) or not valid_token(self.lineage_id, UUID)
                or not valid_token(self.host_id, SCOPE_ID) or not valid_token(self.audience)
                or not valid_token(self.audit_ledger_id, UUID)):
            raise RevocationError("invalid_revocation_binding")
        return dict(authority_id=self.authority_id, lineage_id=self.lineage_id,
                    host_id=self.host_id, audience=self.audience, audit_ledger_id=self.audit_ledger_id)


@dataclass(frozen=True)
class VerifiedCheckpoint:
    """Adapter-owned projection; not proof format or client-deserializable token."""
    challenge: str
    checkpoint: dict


class CheckpointReader(Protocol):
    def current(self, binding: Binding, challenge: str, deadline: float) -> VerifiedCheckpoint:
        """Authenticate authority and fresh challenge-bound complete checkpoint.

        Must return authoritative current cumulative set, not a cached snapshot.
        This source lab supplies fixtures only; no proof/transport is implemented.
        """
        ...


@lru_cache(maxsize=1)
def validator():
    schema = json.loads((t.ROOT / "contracts/authorization/v0.1-candidate/revocation-checkpoint.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def denial(kind, authority, reference):
    if (kind not in ("session", "grant", "receipt") or not valid_token(authority)
            or not (valid_token(reference, UUID) if kind == "receipt" else valid_token(reference))):
        raise RevocationError("invalid_revocation_reference")
    return {"kind": kind, "authority_id": authority, "reference": reference}


def key(row):
    if type(row) is not dict or set(row) != {"kind", "authority_id", "reference"}:
        raise RevocationError("invalid_revocation_record")
    denial(row["kind"], row["authority_id"], row["reference"])
    return row["kind"], row["authority_id"], row["reference"]


def keys(rows):
    if type(rows) is not list or len(rows) > MAX_DENIALS:
        raise RevocationError("revocation_capacity")
    result = [key(row) for row in rows]
    if result != sorted(set(result)):
        raise RevocationError("revocations_not_unique_sorted")
    return set(result)


def rows(values):
    return [denial(*value) for value in sorted(values)]


def validate_checkpoint(checkpoint, binding):
    if type(checkpoint) is not dict or set(checkpoint) != {
            "schema_version", "binding", "sequence", "revoked", "grants_authority", "actuation_enabled"}:
        raise RevocationError("invalid_checkpoint")
    if (checkpoint["schema_version"] != CHECKPOINT or checkpoint["binding"] != binding.record()
            or not exact_int(checkpoint["sequence"]) or checkpoint["sequence"] < 1
            or checkpoint["grants_authority"] is not False or checkpoint["actuation_enabled"] is not False):
        raise RevocationError("invalid_checkpoint_binding")
    keys(checkpoint["revoked"])
    if not validator().is_valid(checkpoint):
        raise RevocationError("invalid_checkpoint_schema")
    return checkpoint


def _private_identity(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
        raise RevocationError("unsafe_revocation_file")
    return info.st_dev, info.st_ino


def private(fd):
    return _private_identity(os.fstat(fd))


def _named_identity(dirfd, name):
    return _private_identity(os.stat(name, dir_fd=dirfd, follow_symlinks=False))


@contextmanager
def _owned_fd(fd):
    """Close exactly once; a secondary close failure cannot hide the first error."""
    try:
        yield fd
    except BaseException as primary:
        try:
            os.close(fd)
        except BaseException:
            primary.cleanup_failed = True
        raise
    else:
        os.close(fd)


def directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise RevocationError("unsafe_revocation_directory")
        return fd
    except BaseException as primary:
        try:
            os.close(fd)
        except BaseException:
            primary.cleanup_failed = True
        raise


def _check_owner(path, dirfd, lockfd, lock_inode, *, error=RevocationError, prefix="revocation"):
    """Revalidate the original owner directory and held lock descriptor.

    The caller holds its exclusive flock throughout the operation. This is a
    cooperating same-UID owner model, not protection against hostile writers.
    Never reacquire a lost lock or trust a newly substituted lock file.
    """
    now, opened = path.lstat(), os.fstat(dirfd)
    if (not stat.S_ISDIR(now.st_mode) or not stat.S_ISDIR(opened.st_mode)
            or (now.st_dev, now.st_ino) != (opened.st_dev, opened.st_ino)
            or now.st_uid != os.getuid() or opened.st_uid != os.getuid()
            or stat.S_IMODE(now.st_mode) != 0o700 or stat.S_IMODE(opened.st_mode) != 0o700):
        raise error(prefix + "_directory_changed")
    if private(lockfd) != lock_inode or _named_identity(dirfd, LOCK) != lock_inode:
        raise error(prefix + "_lock_changed")


def _envelope(data):
    raw = canonical({"payload": data, "sha256": digest(data)}).encode("ascii") + b"\n"
    if len(raw) > MAX_BYTES:
        raise RevocationError("revocation_size_limit")
    return raw


def _exact_fd(fd, expected, identity):
    # Check bytes, not just the count returned by the writer or file size.
    if private(fd) != identity or os.fstat(fd).st_size != len(expected):
        raise RevocationError("revocation_readback_mismatch")
    if os.lseek(fd, 0, os.SEEK_SET) != 0:
        raise RevocationError("revocation_readback_seek")
    result = bytearray()
    while len(result) <= len(expected):
        count = min(8192, len(expected) + 1 - len(result))
        chunk = os.read(fd, count)
        if type(chunk) is not bytes or len(chunk) > count:
            raise RevocationError("revocation_readback_progress")
        if not chunk:
            break
        result.extend(chunk)
    if bytes(result) != expected or private(fd) != identity or os.fstat(fd).st_size != len(expected):
        raise RevocationError("revocation_readback_mismatch")


def _exact_named(dirfd, name, expected, identity=None):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    with _owned_fd(fd):
        observed = private(fd)
        if identity is not None and observed != identity:
            raise RevocationError("revocation_file_identity_changed")
        _exact_fd(fd, expected, observed)
    if _named_identity(dirfd, name) != observed:
        raise RevocationError("revocation_file_identity_changed")
    return observed


def _prior_target(dirfd, previous, identity=None):
    if previous is None:
        try:
            os.stat(STATE, dir_fd=dirfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        raise RevocationError("revocation_creation_target_exists")
    return _exact_named(dirfd, STATE, previous, identity)


def atomic(dirfd, data, *, previous, owner_check):
    """Private native-envelope writer, full-write-or-fail (source lab only).

    previous is the owner's retained native state, or None for creation, not
    an independent external anti-rollback reference. The caller holds the
    existing lock. No generic bytes API, retry, reset or staging adoption.
    """
    phase = "PREFLIGHT"
    outcome = "UNCHANGED_BY_OPERATION"
    try:
        if not callable(owner_check):
            raise RevocationError("revocation_owner_check_required")
        blob = _envelope(data)
        prior = None if previous is None else _envelope(previous)
        owner_check()
        old_identity = _prior_target(dirfd, prior)
        phase = "CREATE"
        name = ".pending-" + secrets.token_hex(16)
        fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dirfd)
        with _owned_fd(fd):
            phase = "CHECK"
            os.fchmod(fd, 0o600)
            identity = private(fd)
            if _named_identity(dirfd, name) != identity:
                raise RevocationError("revocation_stage_identity_changed")
            phase = "WRITE"
            progress = os.write(fd, blob)
            # One checked unbuffered write; do not loop/replay a short write.
            if type(progress) is not int or progress != len(blob):
                raise RevocationError("revocation_write_progress")
            phase = "FILE_SYNC"
            os.fsync(fd)
            phase = "STAGE_READBACK"
            _exact_fd(fd, blob, identity)
            phase = "STAGE_CLOSE"
        phase = "PRE_REPLACE"
        owner_check()
        _prior_target(dirfd, prior, old_identity)
        # Re-read the same private staging name and exact bytes after close.
        _exact_named(dirfd, name, blob, identity)
        owner_check()
        phase = "REPLACE"
        outcome = "REPLACE_OUTCOME_UNKNOWN"
        os.replace(name, STATE, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        phase = "DIR_SYNC"
        outcome = "REPLACED_DURABILITY_UNKNOWN"
        os.fsync(dirfd)
        phase = "TARGET_READBACK"
        outcome = "LOCAL_SYNCED_UNVERIFIED"
        _exact_named(dirfd, STATE, blob, identity)
        owner_check()
    except BaseException as primary:
        # Private diagnostic only. Never mask the error, imply receipt,
        # infer rollback, unlink a potentially substituted name or retry.
        primary.persistence_phase = phase
        primary.persistence_outcome = outcome
        raise
    # Successful replace consumed the stage. Failed stages remain for review.


class RevocationStore:
    """Private creation-only snapshot, one owner, no silent reset or eviction."""
    @classmethod
    def initialize(cls, path, binding):
        bound = binding.record()
        path = Path(path).absolute()
        path.mkdir(mode=0o700)
        fd = directory(path)
        with _owned_fd(fd):
            lock = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            with _owned_fd(lock):
                os.fchmod(lock, 0o600)
                inode = private(lock)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.fsync(lock)
                def check():
                    _check_owner(path, fd, lock, inode)
                atomic(fd, {"version": VERSION, "binding": bound, "generation": 0,
                            "checkpoint": None, "revoked": [], "pending": False, "blocked": False},
                         previous=None, owner_check=check)
                parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                with _owned_fd(parent):
                    os.fsync(parent)
                check()

    def __init__(self, path, binding):
        binding.record()
        self.binding = binding
        self.path = Path(path).absolute()
        self._dir = directory(self.path)
        self._lock = None
        self.healthy = False
        self._claim_lock = threading.Lock()
        self._claimed = False
        try:
            self._lock = os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._dir)
            self._lock_inode = private(self._lock)
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._state = self._read()
            self.healthy = True
        except BaseException:
            self.close()
            raise

    def _check_path(self):
        _check_owner(self.path, self._dir, self._lock, self._lock_inode)

    def _validate(self, state):
        if (type(state) is not dict or set(state) != {"version", "binding", "generation", "checkpoint",
                                                     "revoked", "pending", "blocked"}
                or state["version"] != VERSION or state["binding"] != self.binding.record()
                or not exact_int(state["generation"]) or type(state["pending"]) is not bool
                or type(state["blocked"]) is not bool):
            raise RevocationError("invalid_revocation_state")
        revoked = keys(state["revoked"])
        cp = state["checkpoint"]
        previous = keys(validate_checkpoint(cp, self.binding)["revoked"]) if cp is not None else set()
        if not previous <= revoked or (not state["pending"] and previous != revoked):
            raise RevocationError("revocation_checkpoint_inconsistent")
        if cp is not None and state["generation"] == 0:
            raise RevocationError("revocation_generation_invalid")
        return state

    def _read(self):
        self._check_path()
        fd = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._dir)
        with os.fdopen(fd, "rb") as stream:
            private(stream.fileno())
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise RevocationError("revocation_size_limit")
        try:
            wrapper = json.loads(raw.decode("ascii"))
            if (type(wrapper) is not dict or set(wrapper) != {"payload", "sha256"}
                    or canonical(wrapper).encode("ascii") + b"\n" != raw
                    or digest(wrapper["payload"]) != wrapper["sha256"]):
                raise RevocationError("revocation_checksum")
            return self._validate(wrapper["payload"])
        except (ValueError, TypeError, KeyError, RecursionError) as error:
            raise RevocationError("invalid_revocation_state") from error

    def claim_fence(self):
        with self._claim_lock:
            if self._claimed or not self.healthy:
                raise RevocationError("single_fence_required")
            self._claimed = True

    def snapshot(self):
        if not self.healthy:
            raise RevocationError("revocation_store_unavailable")
        try:
            if self._read() != self._state:
                raise RevocationError("revocation_state_changed")
            return deepcopy(self._state)
        except BaseException:
            self.healthy = False
            raise

    def commit(self, state):
        try:
            self.snapshot()
            state = deepcopy(state)
            self._validate(state)
            # No removal or generation rollback even through the trusted store API.
            prior = self._state
            if (state["generation"] <= prior["generation"]
                    or not keys(prior["revoked"]) <= keys(state["revoked"])
                    or (prior["blocked"] and not state["blocked"])):
                raise RevocationError("revocation_state_regression")
            old, new = prior["checkpoint"], state["checkpoint"]
            if old is not None and (new is None or new["sequence"] < old["sequence"]
                    or (new["sequence"] == old["sequence"] and new != old)
                    or (prior["pending"] and not state["pending"] and new["sequence"] <= old["sequence"])):
                raise RevocationError("revocation_checkpoint_regression")
            atomic(self._dir, state, previous=prior, owner_check=self._check_path)
            if self._read() != state:
                raise RevocationError("revocation_commit_readback")
            self._state = state
        except BaseException:
            self.healthy = False
            raise

    def close(self):
        self.healthy = False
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


class DurableFence(a.LocalFence):
    """Mandatory fresh boot reconciliation; deny-only durable local state.

    All notification, reconciliation and read/release operations use the C.3
    guard. Unacknowledged failures require authoritative replay after reopen.
    """
    def __init__(self, store, reader):
        if type(store) is not RevocationStore or not callable(getattr(reader, "current", None)):
            raise RevocationError("store_and_checkpoint_reader_required")
        super().__init__()
        store.claim_fence()
        self.store = store
        self._reader = reader
        self._available = False

    def _advance_state(self, state):
        if state["generation"] >= a.MAX_FENCE:
            raise t.AuthorityUnavailable("revocation_generation_exhausted")
        state["generation"] += 1

    def reconcile(self, deadline, *, after_commit=None):
        """Fresh challenge; optional trusted delivery ACK before readiness.

        The callback runs under the same fence after durable commit. Failure
        faults this process; retained denial state is not rolled back.
        """
        if after_commit is not None and not callable(after_commit):
            raise RevocationError("invalid_commit_callback")
        with self._notification_guard(deadline):
            self._available = False
            if self._fault.is_set():
                raise t.AuthorityUnavailable("revocation_faulted_reopen_required")
            state = self.store.snapshot()
            if state["blocked"]:
                raise t.AuthorityUnavailable("revocation_store_blocked")
            challenge = str(uuid4())
            verified = self._reader.current(self.store.binding, challenge, deadline)
            t.remaining(deadline)
            if type(verified) is not VerifiedCheckpoint or verified.challenge != challenge:
                raise RevocationError("unverified_checkpoint")
            checkpoint = validate_checkpoint(deepcopy(verified.checkpoint), self.store.binding)
            old = state["checkpoint"]
            if old is not None and (checkpoint["sequence"] < old["sequence"]
                    or (checkpoint["sequence"] == old["sequence"] and checkpoint != old)
                    or (state["pending"] and checkpoint["sequence"] <= old["sequence"])):
                raise RevocationError("stale_or_conflicting_checkpoint")
            if not keys(state["revoked"]) <= keys(checkpoint["revoked"]):
                raise RevocationError("checkpoint_missing_durable_revocation")
            state.update(checkpoint=checkpoint, revoked=deepcopy(checkpoint["revoked"]), pending=False)
            self._advance_state(state)
            self.store.commit(state)
            t.remaining(deadline)
            if after_commit is not None:
                after_commit(deepcopy(checkpoint), deadline)
                t.remaining(deadline)
            self._available = True
            return self.inspect()

    def _notify(self, deadline, mutate):
        with self._notification_guard(deadline):
            self._available = False
            if self._fault.is_set():
                raise t.AuthorityUnavailable("revocation_faulted_reopen_required")
            state = self.store.snapshot()
            if state["blocked"]:
                raise t.AuthorityUnavailable("revocation_store_blocked")
            mutate(state)
            self._advance_state(state)
            self.store.commit(state)
            t.remaining(deadline)
            return state["blocked"]

    def invalidate(self, deadline):
        self._notify(deadline, lambda state: state.update(pending=True))

    def revoke(self, kind, authority, reference, deadline):
        value = key(denial(kind, authority, reference))
        def mutate(state):
            revoked = keys(state["revoked"])
            if value in revoked:
                return
            if len(revoked) >= MAX_DENIALS:
                state["blocked"] = True
                return
            revoked.add(value)
            state.update(revoked=rows(revoked), pending=True)
        if self._notify(deadline, mutate):
            raise t.AuthorityUnavailable("revocation_capacity_exhausted")

    def fail_closed(self, deadline):
        self._notify(deadline, lambda state: state.update(blocked=True))

    def generation(self):
        try:
            state = self.store.snapshot()
            if (not self._available or self._fault.is_set() or state["blocked"]
                    or state["pending"] or state["checkpoint"] is None):
                raise t.AuthorityUnavailable("restart_reconciliation_required")
            return state["generation"]
        except Exception as error:
            raise t.AuthorityUnavailable("durable_revocation_unavailable") from error

    def allowed(self, context, intent, receipt):
        try:
            self.generation()
            bound = self.store.binding
            if (intent["scope"]["host_id"] != bound.host_id
                    or intent["audience"] != bound.audience):
                return False
            revoked = keys(self.store.snapshot()["revoked"])
            return not any(value in revoked for value in (
                ("session", context.principal.issuer_id, context.principal.session_id),
                ("grant", context.policy_authority_id, intent["grant_id"]),
                ("receipt", context.policy_authority_id, receipt),
            ))
        except Exception:
            return False

    def inspect(self):
        state = self.store.snapshot()
        return {"state": state, "ready": self._available and not self._fault.is_set()
                and not state["blocked"] and not state["pending"] and state["checkpoint"] is not None,
                "grants_authority": False, "actuation_enabled": False}

    def check_profile_binding(self, owner, audit):
        if (self.store.binding.host_id != owner._port._host_id
                or not audit.healthy or audit.header["ledger_id"] != self.store.binding.audit_ledger_id):
            raise RevocationError("revocation_profile_binding_mismatch")


class DurableStatusProfile(a.FencedStatusProfile):
    """C.4A requires durable fence; C.3 remains comparison lab only."""
    def __init__(self, owner, audit, resolver, fence):
        if type(fence) is not DurableFence:
            raise RevocationError("durable_revocation_required")
        super().__init__(owner, audit, resolver, fence)
