"""C.4B.2C authenticated cumulative deny notification/ACK source lab.

One provisioned source and one bound consumer per feed. Complete snapshots,
not a provider event bus. No listener, issuer, grant or production authority.
Reuse C.4A checkpoint shape and private atomic persistence primitives.
"""
from contextlib import contextmanager
from copy import deepcopy
import fcntl
from functools import lru_cache
import json
import os
from pathlib import Path
import stat
import struct
import threading
from uuid import uuid4

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from . import durable_revocation as v
from . import transport as t
from .durable_audit import canonical, digest
from .evaluate import UUID, exact_int, valid_token

VERSION = "openrgd.periph.revocation-delivery.v0.1-candidate"
FEED_VERSION = "openrgd.periph.revocation-feed-store.v0.1-candidate"
SCHEMAS = t.ROOT / "contracts/authorization/v0.1-candidate"
MAX_FRAME = 128 * 1024


class DeliveryError(t.ReviewError):
    pass


def reference(cp):
    return {"sequence": cp["sequence"], "sha256": digest(cp)}


def checkpoint(binding, entries):
    return v.validate_checkpoint({
        "schema_version": v.CHECKPOINT, "binding": binding.record(),
        "sequence": len(entries)+1, "revoked": v.rows({v.key(row) for row in entries}),
        "grants_authority": False, "actuation_enabled": False,
    }, binding)


def valid_reference(row):
    return (type(row) is dict and set(row) == {"sequence", "sha256"}
            and exact_int(row["sequence"]) and row["sequence"] > 0
            and valid_token(row["sha256"], t.PIN))


@lru_cache(maxsize=1)
def validator():
    cp = json.loads((SCHEMAS / "revocation-checkpoint.schema.json").read_text())
    contract = json.loads((SCHEMAS / "revocation-delivery.schema.json").read_text())
    Draft202012Validator.check_schema(contract)
    registry = Registry().with_resource(cp["$id"], Resource.from_contents(cp))
    return Draft202012Validator(contract, registry=registry)


def message(kind, binding, challenge, **fields):
    return dict(schema_version=VERSION, kind=kind, binding=binding.record(),
                challenge=challenge, grants_authority=False, actuation_enabled=False, **fields)


def checked(row, kind, binding, challenge=None):
    if (type(row) is not dict or not validator().is_valid(row)
            or row["kind"] != kind or row["binding"] != binding.record()
            or not valid_token(row["challenge"], UUID)
            or (challenge is not None and row["challenge"] != challenge)):
        raise DeliveryError("revocation_delivery_mismatch")
    for field in ("known", "committed", "current"):
        if field in row and not (field == "known" and row[field] is None):
            if not valid_reference(row[field]):
                raise DeliveryError("invalid_checkpoint_reference")
    if "checkpoint" in row:
        v.validate_checkpoint(row["checkpoint"], binding)
    return row


def _read_with_budget(stream, count, budget):
    if type(count) is not int or not 0 < count <= MAX_FRAME:
        raise DeliveryError("invalid_delivery_count")
    out = bytearray()
    while len(out) < count:
        chunk = budget.recv(stream, min(8192, count-len(out)))
        if not chunk:
            raise DeliveryError("incomplete_delivery_frame")
        out.extend(chunk)
    return bytes(out)


def _read_exact(stream, count, deadline):
    return _read_with_budget(stream, count, t._FrameBudget(deadline))


def receive(stream, deadline):
    # Header, payload and JSON validation share the same observed clock.
    budget = t._FrameBudget(deadline)
    length = struct.unpack("!I", _read_with_budget(stream, 4, budget))[0]
    if not 0 < length <= MAX_FRAME:
        raise DeliveryError("delivery_frame_limit")
    raw = _read_with_budget(stream, length, budget)
    try:
        row = json.loads(raw.decode("ascii"), object_pairs_hook=t._unique,
                         parse_constant=t._reject_number, parse_float=t._reject_number)
        if canonical(row).encode("ascii") != raw:
            raise DeliveryError("noncanonical_delivery_frame")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise DeliveryError("invalid_delivery_json") from None
    budget.remaining()
    return row


def send(stream, row, deadline):
    budget = t._FrameBudget(deadline)
    raw = canonical(row).encode("ascii")
    if not 0 < len(raw) <= MAX_FRAME:
        raise DeliveryError("delivery_frame_limit")
    budget.sendall(stream, struct.pack("!I", len(raw)) + raw)


class FeedStore:
    """Bounded durable one-consumer outbox for an independently authorized lab.

    Ordered append-only deny entries reconstruct every prefix checkpoint.
    ACK is monotone and is not authority or proof of a physical effect.
    Same-UID filesystem trust; no independent anti-rollback anchor.
    """
    @classmethod
    def initialize(cls, path, binding):
        bound = binding.record()
        path = Path(path).absolute()
        path.mkdir(mode=0o700)
        fd = v.directory(path)
        with v._owned_fd(fd):
            lock = os.open(v.LOCK, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            with v._owned_fd(lock):
                os.fchmod(lock, 0o600)
                inode = v.private(lock)
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.fsync(lock)
                def check():
                    v._check_owner(path, fd, lock, inode, error=DeliveryError, prefix="feed")
                v.atomic(fd, {"version": FEED_VERSION, "binding": bound,
                              "entries": [], "acked": 0, "blocked": False},
                         previous=None, owner_check=check)
                parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                with v._owned_fd(parent):
                    os.fsync(parent)
                check()

    def __init__(self, path, binding):
        binding.record()
        self.binding = binding
        self.path = Path(path).absolute()
        self._dir = v.directory(self.path)
        self._lock = None
        self._mutex = threading.Lock()
        self._fault = threading.Event()
        self.healthy = False
        try:
            self._lock = os.open(v.LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=self._dir)
            self._lock_inode = v.private(self._lock)
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._state = self._read()
            self.healthy = True
        except BaseException:
            self.close()
            raise

    def _check_path(self):
        v._check_owner(self.path, self._dir, self._lock, self._lock_inode,
                       error=DeliveryError, prefix="feed")

    def _validate(self, state):
        if (type(state) is not dict or set(state) != {"version", "binding", "entries", "acked", "blocked"}
                or state["version"] != FEED_VERSION or state["binding"] != self.binding.record()
                or type(state["entries"]) is not list or len(state["entries"]) > v.MAX_DENIALS
                or not exact_int(state["acked"]) or state["acked"] > len(state["entries"])+1
                or type(state["blocked"]) is not bool):
            raise DeliveryError("invalid_feed_state")
        keys = [v.key(row) for row in state["entries"]]
        if len(set(keys)) != len(keys):
            raise DeliveryError("duplicate_feed_denial")
        checkpoint(self.binding, state["entries"])
        return state

    def _read(self):
        self._check_path()
        fd = os.open(v.STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self._dir)
        with os.fdopen(fd, "rb") as stream:
            v.private(stream.fileno())
            raw = stream.read(v.MAX_BYTES+1)
        if len(raw) > v.MAX_BYTES:
            raise DeliveryError("feed_size_limit")
        try:
            wrapper = json.loads(raw.decode("ascii"), object_pairs_hook=t._unique,
                                 parse_constant=t._reject_number, parse_float=t._reject_number)
            if (type(wrapper) is not dict or set(wrapper) != {"payload", "sha256"}
                    or canonical(wrapper).encode("ascii")+b"\n" != raw
                    or digest(wrapper["payload"]) != wrapper["sha256"]):
                raise DeliveryError("feed_checksum")
            return self._validate(wrapper["payload"])
        except (ValueError, TypeError, KeyError, RecursionError):
            raise DeliveryError("invalid_feed_state") from None

    @contextmanager
    def _guard(self, deadline, *, notification=False):
        acquired = False
        try:
            acquired = self._mutex.acquire(timeout=t.remaining(deadline))
            if not acquired:
                raise TimeoutError("feed_lock_deadline")
            t.remaining(deadline)
            if not self.healthy or self._fault.is_set():
                raise t.AuthorityUnavailable("feed_unavailable")
            try:
                if self._read() != self._state:
                    raise DeliveryError("feed_state_changed")
            except BaseException:
                self.healthy = False
                raise
            yield
        except BaseException:
            # A missed trusted notification must not leave the source serving
            # old snapshots from memory; sender needs replay/current review.
            if notification:
                self._fault.set()
            raise
        finally:
            if acquired:
                self._mutex.release()

    def _commit(self, next_state):
        try:
            next_state = deepcopy(next_state)
            self._validate(next_state)
            old = self._state
            if (next_state["entries"][:len(old["entries"])] != old["entries"]
                    or next_state["acked"] < old["acked"]
                    or (old["blocked"] and not next_state["blocked"])):
                raise DeliveryError("feed_state_regression")
            v.atomic(self._dir, next_state, previous=old, owner_check=self._check_path)
            if self._read() != next_state:
                raise DeliveryError("feed_commit_readback")
            self._state = next_state
        except BaseException:
            self.healthy = False
            raise

    def _current(self):
        return checkpoint(self.binding, self._state["entries"])

    def append_denial(self, kind, authority, reference_id, deadline):
        """Trusted producer input only; never exposed over the feed wire.

        Return only after persistent append. Duplicate exact deny is idempotent.
        On failure, upstream must replay or reconstruct independently current
        state before a new feed is admitted. No automatic lost-event inference.
        """
        row = v.denial(kind, authority, reference_id)
        with self._guard(deadline, notification=True):
            state = deepcopy(self._state)
            if state["blocked"]:
                raise t.AuthorityUnavailable("feed_blocked")
            if row not in state["entries"]:
                if len(state["entries"]) >= v.MAX_DENIALS:
                    state["blocked"] = True
                    self._commit(state)
                    raise t.AuthorityUnavailable("feed_capacity_exhausted")
                state["entries"].append(row)
                self._commit(state)
            t.remaining(deadline)
            return self._current()

    def _prefix(self, sequence):
        if not exact_int(sequence) or not 1 <= sequence <= len(self._state["entries"])+1:
            raise DeliveryError("unknown_checkpoint_sequence")
        return reference(checkpoint(self.binding, self._state["entries"][:sequence-1]))

    def offer(self, known, deadline):
        with self._guard(deadline):
            if self._state["blocked"]:
                raise t.AuthorityUnavailable("feed_blocked")
            if known is None:
                if self._state["acked"] != 0:
                    raise DeliveryError("receiver_state_missing_after_ack")
            elif (not valid_reference(known) or known["sequence"] < self._state["acked"]
                    or known != self._prefix(known["sequence"])):
                raise DeliveryError("receiver_checkpoint_regression_or_conflict")
            return self._current()

    def acknowledge(self, committed, deadline):
        """Only authenticated exchange handler calls this after exact ACK."""
        with self._guard(deadline):
            if (self._state["blocked"] or not valid_reference(committed)
                    or committed != self._prefix(committed["sequence"])
                    or committed["sequence"] < self._state["acked"]):
                raise DeliveryError("invalid_feed_ack")
            if committed["sequence"] != self._state["acked"]:
                state = deepcopy(self._state)
                state["acked"] = committed["sequence"]
                self._commit(state)
            t.remaining(deadline)
            return reference(self._current())

    def inspect(self, deadline):
        with self._guard(deadline):
            cp = self._current()
            return {"head": reference(cp), "acked": self._state["acked"],
                    "pending": cp["sequence"] > self._state["acked"],
                    "blocked": self._state["blocked"], "grants_authority": False}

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


def serve_connected(raw, tls_context, *, consumer_pin, feed, source_check, deadline):
    """One exact authenticated pull/notification/ACK/confirmation exchange."""
    if (type(feed) is not FeedStore or not valid_token(consumer_pin, t.PIN)
            or not callable(source_check)):
        raise DeliveryError("invalid_feed_profile")
    bound = feed.binding
    with raw:
        with t.handshake(raw, tls_context, server_side=True, deadline=deadline) as stream:
            if t.peer_pin(stream) != consumer_pin:
                raise DeliveryError("unapproved_revocation_consumer")
            request = checked(receive(stream, deadline), "pull", bound)
            challenge = request["challenge"]
            # Trusted upstream refresh/replay is required even after reopening
            # the feed. A durable local snapshot is not independent freshness.
            source_check(feed, deadline)
            t.remaining(deadline)
            cp = feed.offer(request["known"], deadline)
            ref = reference(cp)
            send(stream, message("notification", bound, challenge, checkpoint=cp), deadline)
            ack = checked(receive(stream, deadline), "ack", bound, challenge)
            if ack["committed"] != ref:
                raise DeliveryError("ack_not_for_offered_checkpoint")
            source_check(feed, deadline)
            t.remaining(deadline)
            current = feed.acknowledge(ref, deadline)
            send(stream, message("committed", bound, challenge, committed=ref, current=current), deadline)


class DeliveryReader:
    """Adapter owned by one trusted receiver; C.4A fence still owns commit.

    One-use connected exchange per reconcile, exact configured certificate pin.
    A confirmation lost after persistence is a failed reconcile, not permission
    to use cached readiness. Explicit reopen/reconcile after fault.
    """
    def __init__(self, store, dial, tls_context, hostname, server_pin):
        if type(store) is not v.RevocationStore or not callable(dial) or not valid_token(server_pin, t.PIN):
            raise DeliveryError("invalid_delivery_reader")
        self.store, self._dial, self._tls = store, dial, tls_context
        self._hostname, self._pin = hostname, server_pin
        self._stream = None
        self._challenge = None
        self._offered = None
        self._sync_lock = threading.Lock()
        self._sync_thread = None

    def current(self, binding, challenge, deadline):
        if (self._sync_thread != threading.get_ident() or binding != self.store.binding
                or self._stream is not None or not valid_token(challenge, UUID)):
            raise DeliveryError("delivery_reader_binding")
        state = self.store.snapshot()
        known = reference(state["checkpoint"]) if state["checkpoint"] is not None else None
        raw = self._dial(deadline)
        try:
            stream = t.handshake(raw, self._tls, server_side=False,
                                 hostname=self._hostname, deadline=deadline)
            self._stream = stream
            if t.peer_pin(stream) != self._pin:
                raise DeliveryError("unapproved_revocation_source")
            send(stream, message("pull", binding, challenge, known=known), deadline)
            row = checked(receive(stream, deadline), "notification", binding, challenge)
            self._challenge = challenge
            self._offered = deepcopy(row["checkpoint"])
            return v.VerifiedCheckpoint(challenge, deepcopy(self._offered))
        except BaseException:
            raw.close()
            self.close()
            raise

    def after_commit(self, cp, deadline):
        if self._sync_thread != threading.get_ident() or self._stream is None or cp != self._offered:
            raise DeliveryError("no_matching_notification")
        state = self.store.snapshot()
        if state["checkpoint"] != cp or state["pending"] or state["blocked"]:
            raise DeliveryError("checkpoint_not_durably_committed")
        ref = reference(cp)
        bound, challenge = self.store.binding, self._challenge
        try:
            send(self._stream, message("ack", bound, challenge, committed=ref), deadline)
            row = checked(receive(self._stream, deadline), "committed", bound, challenge)
            if row["committed"] != ref or row["current"] != ref:
                raise DeliveryError("feed_advanced_or_ack_conflict")
        finally:
            self.close()

    def reconcile(self, fence, deadline):
        if type(fence) is not v.DurableFence or fence.store is not self.store or fence._reader is not self:
            raise DeliveryError("delivery_fence_binding")
        if not self._sync_lock.acquire(timeout=t.remaining(deadline)):
            raise TimeoutError("delivery_reader_busy")
        try:
            self._sync_thread = threading.get_ident()
            return fence.reconcile(deadline, after_commit=self.after_commit)
        finally:
            self.close()
            self._sync_thread = None
            self._sync_lock.release()

    def close(self):
        if self._stream is not None:
            self._stream.close()
        self._stream = self._challenge = self._offered = None
