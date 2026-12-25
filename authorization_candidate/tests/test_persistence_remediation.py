"""E.3C.4A: actual owner-native writer/store faults; Linux source lab only."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t
import test_durable_revocation as fixtures
import test_revocation_delivery as wire_fixtures


KINDS = ("receiver", "feed_append", "feed_ack")
OLD = ("grant", "fixture-policy", "retained-grant")
NEW = ("session", "fixture-issuer", "new-session")
STAGE = ".pending-" + "ab" * 16


def limit():
    return time.monotonic() + 5


def envelope(payload):
    def canonical(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False).encode("ascii")
    return canonical({"payload": payload, "sha256": hashlib.sha256(canonical(payload)).hexdigest()}) + b"\n"


class Scenario:
    """Prepare an independent expected transition before faulting actual owner."""
    def __init__(self, path, kind):
        self.path, self.kind = path, kind
        self.binding = fixtures.make_binding()
        if kind == "receiver":
            v.RevocationStore.initialize(path, self.binding)
            with self.open() as store:
                reader = fixtures.FixtureReader(fixtures.checkpoint(self.binding, 1, {OLD}))
                v.DurableFence(store, reader).reconcile(limit())
        else:
            d.FeedStore.initialize(path, self.binding)
            with self.open() as store:
                cp = store.append_denial(*OLD, limit())
                self.ack = d.reference(cp)
                if kind == "feed_append":
                    store.acknowledge(self.ack, limit())
        self.before = (path / v.STATE).read_bytes()
        self.old = json.loads(self.before)["payload"]
        self.new = deepcopy(self.old)
        if kind == "receiver":
            self.new["generation"] += 1
            self.new["revoked"].append(dict(kind=NEW[0], authority_id=NEW[1], reference=NEW[2]))
            self.new["revoked"].sort(key=lambda row: (row["kind"], row["authority_id"], row["reference"]))
            self.new["pending"] = True
        elif kind == "feed_append":
            self.new["entries"].append(dict(kind=NEW[0], authority_id=NEW[1], reference=NEW[2]))
        else:
            self.new["acked"] = self.ack["sequence"]
        self.after = envelope(self.new)

    def open(self):
        cls = v.RevocationStore if self.kind == "receiver" else d.FeedStore
        return cls(self.path, self.binding)

    def invoke(self, store):
        if self.kind == "receiver":
            reader = fixtures.FixtureReader(fixtures.checkpoint(self.binding, 1, {OLD}))
            fence = v.DurableFence(store, reader)
            return fence.revoke(*NEW, limit())
        if self.kind == "feed_append":
            return store.append_denial(*NEW, limit())
        return store.acknowledge(self.ack, limit())


class FaultOS:
    """Only intercept the selected private writer's actual syscall boundary.

    Filesystem syscalls otherwise use the real local temporary filesystem.
    Injected return values need not be possible on an honest POSIX adapter.
    """
    def __init__(self, path, mode):
        self.identity = (path.stat().st_dev, path.stat().st_ino) if path.exists() else None
        self.mode = mode
        self.path = path
        self.stage_fd = None
        self.stage_name = None
        self.stage_dir = None
        self.target_fd = None
        self.replaced = False
        self.stage_sync = False
        self.dir_sync = False
        self.write_calls = 0
        self.replace_calls = 0
        self.stage_close_calls = 0

    def __getattr__(self, name):
        return getattr(os, name)

    def matches(self, fd):
        if fd is None:
            return False
        info = os.fstat(fd)
        return (info.st_dev, info.st_ino) == self.identity or (
            self.identity is None and (info.st_dev, info.st_ino) ==
            (self.path.stat().st_dev, self.path.stat().st_ino))

    def open(self, name, flags, *args, **kwargs):
        fd = os.open(name, flags, *args, **kwargs)
        dirfd = kwargs.get("dir_fd")
        if (isinstance(name, str) and name.startswith(".pending-")
                and flags & os.O_CREAT and self.matches(dirfd)):
            self.stage_fd, self.stage_name, self.stage_dir = fd, name, dirfd
            if self.mode == "exit_create":
                os._exit(73)
            if self.mode == "create_error":
                os.close(fd)
                self.stage_fd = None
                raise OSError("fixture_create_uncertain")
        elif name == v.STATE and self.replaced and self.matches(dirfd):
            self.target_fd = fd
        return fd

    def fchmod(self, fd, mode):
        return os.fchmod(fd, 0o644 if fd == self.stage_fd and self.mode == "stage_mode" else mode)

    def write(self, fd, data):
        if fd != self.stage_fd:
            return os.write(fd, data)
        self.write_calls += 1
        if self.mode == "exit_write":
            os.write(fd, data[:1])
            os._exit(73)
        if self.mode in ("short", "short_then_error", "short_close", "lying_full", "write_error"):
            n = os.write(fd, data[:1])
            if self.mode == "write_error" or (self.mode == "short_then_error" and self.write_calls > 1):
                raise OSError("fixture_write")
            return len(data) if self.mode == "lying_full" else n
        if self.mode == "zero":
            return 0
        if self.mode == "wrong_bytes":
            return os.write(fd, b"x" * len(data))
        count = os.write(fd, data)
        if self.mode == "excess":
            return count + 1
        if self.mode == "bool":
            return True
        if self.mode == "float":
            return float(count)
        if self.mode == "negative":
            return -1
        if self.mode == "none":
            return None
        if self.mode == "lock_changed":
            os.rename(v.LOCK, "held-lock", src_dir_fd=self.stage_dir, dst_dir_fd=self.stage_dir)
            other = os.open(v.LOCK, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600, dir_fd=self.stage_dir)
            os.close(other)
        if self.mode == "prior_changed":
            other = os.open(v.STATE, os.O_WRONLY | os.O_TRUNC, dir_fd=self.stage_dir)
            try:
                os.write(other, b"fixture_independent_change")
            finally:
                os.close(other)
        if self.mode == "stage_hardlink":
            os.link(self.stage_name, "other-link", src_dir_fd=self.stage_dir, dst_dir_fd=self.stage_dir,
                    follow_symlinks=False)
        return count

    def close(self, fd):
        stage = fd == self.stage_fd
        if stage:
            self.stage_close_calls += 1
            self.stage_fd = None
        if fd == self.target_fd:
            self.target_fd = None
        os.close(fd)
        if stage:
            if self.mode == "stage_substituted":
                os.rename(self.stage_name, "saved-stage", src_dir_fd=self.stage_dir,
                          dst_dir_fd=self.stage_dir)
                os.symlink("saved-stage", self.stage_name, dir_fd=self.stage_dir)
            if self.mode in ("close_error", "short_close", "sync_close"):
                raise OSError("fixture_close")

    def fsync(self, fd):
        if fd == self.stage_fd:
            if self.mode == "exit_file_sync":
                os._exit(73)
            if self.mode in ("file_sync", "sync_close"):
                raise OSError("fixture_file_sync")
            os.fsync(fd)
            self.stage_sync = True
            return
        if self.replaced and stat.S_ISDIR(os.fstat(fd).st_mode) and self.matches(fd):
            if self.mode == "exit_dir_sync":
                os._exit(73)
            if self.mode == "dir_sync":
                raise OSError("fixture_dir_sync")
            os.fsync(fd)
            self.dir_sync = True
            if self.mode == "exit_after_sync":
                os._exit(73)
            return
        return os.fsync(fd)

    def replace(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        if self.matches(src_dir_fd) and src == self.stage_name:
            self.replace_calls += 1
            if self.mode == "exit_before_replace":
                os._exit(73)
            if self.mode == "replace_before":
                raise OSError("fixture_replace_before")
            os.replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            self.replaced = True
            if self.mode == "exit_replace":
                os._exit(73)
            if self.mode == "replace_after":
                raise OSError("fixture_replace_after")
            return
        return os.replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def read(self, fd, n):
        data = os.read(fd, n)
        if fd == self.target_fd and self.mode == "target_readback" and data:
            return bytes([data[0] ^ 1]) + data[1:]
        return data

    def unlink(self, *args, **kwargs):
        # The writer must never attempt a stage unlink in this profile.
        if args and isinstance(args[0], str) and args[0].startswith(".pending-"):
            raise AssertionError("unexpected_stage_cleanup")
        return os.unlink(*args, **kwargs)


class PersistenceRemediation(unittest.TestCase):
    def check_reopen(self, scenario, expected):
        self.assertEqual((scenario.path / v.STATE).read_bytes(), expected)
        state = json.loads(expected)["payload"]
        with scenario.open() as store:
            if scenario.kind == "receiver":
                self.assertEqual(store.snapshot(), state)
                fence = v.DurableFence(store, fixtures.FixtureReader(fixtures.checkpoint(scenario.binding, 1, {OLD})))
                self.assertFalse(fence.inspect()["ready"])
                with self.assertRaises(t.AuthorityUnavailable):
                    fence.generation()
            else:
                summary = store.inspect(limit())
                self.assertEqual(summary["acked"], state["acked"])
                self.assertEqual(summary["head"]["sequence"], len(state["entries"]) + 1)
                self.assertFalse(summary["grants_authority"])

    def fault(self, scenario, mode, outcome, expected, *, phase=None, error=None):
        adapter = FaultOS(scenario.path, mode)
        with scenario.open() as store:
            with patch.object(v, "os", adapter), patch.object(v.secrets, "token_hex", return_value="ab"*16):
                with self.assertRaises((v.RevocationError, d.DeliveryError, OSError)) as caught:
                    scenario.invoke(store)
            self.assertFalse(store.healthy)
            if scenario.kind == "receiver":
                with self.assertRaises(v.RevocationError):
                    store.snapshot()
            else:
                with self.assertRaises(t.AuthorityUnavailable):
                    store.inspect(limit())
        failure = caught.exception
        self.assertEqual(failure.persistence_outcome, outcome)
        if phase:
            self.assertEqual(failure.persistence_phase, phase)
        if error:
            self.assertEqual(str(failure), error)
        self.assertEqual((scenario.path / v.STATE).read_bytes(), expected)
        return adapter, failure

    def child_exit(self, scenario, mode, expected):
        pid = os.fork()
        if pid == 0:
            try:
                with scenario.open() as store:
                    with patch.object(v, "os", FaultOS(scenario.path, mode)), patch.object(v.secrets, "token_hex", return_value="ab"*16):
                        scenario.invoke(store)
                        if mode == "exit_after_return":
                            os._exit(73)
            except BaseException:
                os._exit(91)
            os._exit(92)
        end = time.monotonic() + 10
        while True:
            got, status = os.waitpid(pid, os.WNOHANG)
            if got:
                break
            if time.monotonic() >= end:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                self.fail("child_timeout")
            time.sleep(0.01)
        self.assertEqual(os.waitstatus_to_exitcode(status), 73)
        self.check_reopen(scenario, expected)

    def test_native_full_commit_and_reopen(self):
        for kind in KINDS:
            with self.subTest(kind=kind), TemporaryDirectory() as root:
                scenario = Scenario(Path(root) / "store", kind)
                adapter = FaultOS(scenario.path, "ok")
                with scenario.open() as store, patch.object(v, "os", adapter):
                    scenario.invoke(store)
                    self.assertTrue(store.healthy)
                self.assertEqual(adapter.write_calls, 1)
                self.assertEqual(adapter.replace_calls, 1)
                self.assertTrue(adapter.stage_sync and adapter.dir_sync)
                self.assertFalse(list(scenario.path.glob(".pending-*")))
                self.check_reopen(scenario, scenario.after)

    def test_all_owner_paths_reject_invalid_progress(self):
        for kind in KINDS:
            for mode in ("short", "zero", "excess", "bool", "float", "negative", "none"):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    adapter, _ = self.fault(scenario, mode, "UNCHANGED_BY_OPERATION", scenario.before,
                                            phase="WRITE", error="revocation_write_progress")
                    self.assertEqual(adapter.write_calls, 1)
                    self.assertEqual(adapter.replace_calls, 0)
                    self.assertTrue((scenario.path / STAGE).exists())
                    self.check_reopen(scenario, scenario.before)

    def test_readback_rejects_false_count_and_equal_length_corruption(self):
        for kind in KINDS:
            for mode in ("lying_full", "wrong_bytes"):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    adapter, _ = self.fault(scenario, mode, "UNCHANGED_BY_OPERATION", scenario.before,
                                            phase="STAGE_READBACK")
                    self.assertTrue(adapter.stage_sync)
                    self.assertEqual(adapter.replace_calls, 0)
                    self.check_reopen(scenario, scenario.before)

    def test_close_cannot_replace_or_mask_primary(self):
        for kind in KINDS:
            for mode, phase, message in (("short_close", "WRITE", "revocation_write_progress"),
                                         ("sync_close", "FILE_SYNC", "fixture_file_sync"),
                                         ("close_error", "STAGE_CLOSE", "fixture_close")):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    adapter, error = self.fault(scenario, mode, "UNCHANGED_BY_OPERATION",
                                                scenario.before, phase=phase, error=message)
                    self.assertEqual(adapter.stage_close_calls, 1)
                    self.assertEqual(getattr(error, "cleanup_failed", False), mode != "close_error")
                    self.assertEqual(adapter.replace_calls, 0)
                    self.check_reopen(scenario, scenario.before)

    def test_staging_identity_mode_link_and_collision(self):
        for kind in KINDS:
            for mode in ("collision", "stage_mode", "stage_substituted", "stage_hardlink"):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    if mode == "collision":
                        (scenario.path / STAGE).write_bytes(b"untouched")
                        (scenario.path / STAGE).chmod(0o600)
                    adapter, _ = self.fault(scenario, mode, "UNCHANGED_BY_OPERATION", scenario.before)
                    self.assertEqual(adapter.replace_calls, 0)
                    if mode == "collision":
                        self.assertEqual((scenario.path / STAGE).read_bytes(), b"untouched")
                    self.check_reopen(scenario, scenario.before)

    def test_owner_lock_and_prior_target_change_refused(self):
        for kind in KINDS:
            for mode in ("lock_changed", "prior_changed"):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    expected = scenario.before if mode == "lock_changed" else b"fixture_independent_change"
                    adapter, _ = self.fault(scenario, mode, "UNCHANGED_BY_OPERATION", expected,
                                            phase="PRE_REPLACE")
                    self.assertEqual(adapter.replace_calls, 0)
                    # Do not restore or automatically adopt an external mutation.

    def test_creation_only_refuses_faulted_partial_directory(self):
        for cls in (v.RevocationStore, d.FeedStore):
            with self.subTest(owner=cls.__name__), TemporaryDirectory() as root:
                path = Path(root) / "store"
                binding = fixtures.make_binding()
                with patch.object(v, "os", FaultOS(path, "short")):
                    with self.assertRaises(v.RevocationError) as caught:
                        cls.initialize(path, binding)
                self.assertEqual(caught.exception.persistence_outcome, "UNCHANGED_BY_OPERATION")
                self.assertFalse((path / v.STATE).exists())
                self.assertTrue(list(path.glob(".pending-*")))
                with self.assertRaises(FileExistsError):
                    cls.initialize(path, binding)
                with self.assertRaises(OSError):
                    cls(path, binding)

    def test_replace_and_post_replace_uncertainty(self):
        for kind in KINDS:
            for mode, outcome, new in (("replace_before", "REPLACE_OUTCOME_UNKNOWN", False),
                                       ("replace_after", "REPLACE_OUTCOME_UNKNOWN", True),
                                       ("dir_sync", "REPLACED_DURABILITY_UNKNOWN", True),
                                       ("target_readback", "LOCAL_SYNCED_UNVERIFIED", True)):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    expected = scenario.after if new else scenario.before
                    self.fault(scenario, mode, outcome, expected)
                    self.check_reopen(scenario, expected)

    def test_process_exit_actual_three_owner_paths(self):
        for kind in KINDS:
            for mode, new in (("exit_create", False), ("exit_write", False),
                              ("exit_file_sync", False), ("exit_before_replace", False),
                              ("exit_replace", True), ("exit_dir_sync", True),
                              ("exit_after_sync", True), ("exit_after_return", True)):
                with self.subTest(kind=kind, mode=mode), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    self.child_exit(scenario, mode, scenario.after if new else scenario.before)

    def test_frozen_file_vectors_on_actual_native_owner_profiles(self):
        # Map only the native-envelope owner seam; never claim a portable
        # bytes ABI or synthesize success for operations not implemented.
        vectors = json.loads((t.ROOT / "docs/portable-leaf-vectors-2026-12-01.json").read_text())["file_vectors"]
        self.assertEqual([x["id"] for x in vectors], ["FILE-%02d" % n for n in range(1, 31)])
        faults = {
            2: ("short", "UNCHANGED_BY_OPERATION", False),
            11: ("collision", "UNCHANGED_BY_OPERATION", False),
            12: ("create_error", "UNCHANGED_BY_OPERATION", False),
            13: ("stage_mode", "UNCHANGED_BY_OPERATION", False),
            14: ("short_then_error", "UNCHANGED_BY_OPERATION", False),
            15: ("zero", "UNCHANGED_BY_OPERATION", False),
            16: ("file_sync", "UNCHANGED_BY_OPERATION", False),
            19: ("replace_after", "REPLACE_OUTCOME_UNKNOWN", True),
            20: ("dir_sync", "REPLACED_DURABILITY_UNKNOWN", True),
            29: ("excess", "UNCHANGED_BY_OPERATION", False),
        }
        exits = {21: ("exit_create", False), 22: ("exit_write", False),
                 23: ("exit_file_sync", False), 24: ("exit_replace", True),
                 25: ("exit_dir_sync", True), 26: ("exit_after_return", True)}
        not_supported = set(range(3, 11)) | {17, 18, 27, 28, 30}
        for kind in KINDS:
            counts = dict(PASS=0, FAIL=0, UNSUPPORTED=0, UNOBSERVABLE=0)
            for vector in vectors:
                n = int(vector["id"][-2:])
                with self.subTest(kind=kind, vector=vector["id"]), TemporaryDirectory() as root:
                    scenario = Scenario(Path(root) / "store", kind)
                    if n in not_supported:
                        status = "UNSUPPORTED"
                        reason = ("native owner/preflight not generic raw bytes" if n <= 10 or n == 30
                                  else "no stage unlink/caller return fault interface")
                    elif n == 1:
                        with scenario.open() as store:
                            scenario.invoke(store)
                        self.check_reopen(scenario, scenario.after)
                        status, reason = "PASS", "exact native envelope commit"
                    elif n in faults:
                        mode, outcome, new = faults[n]
                        if n == 11:
                            (scenario.path / STAGE).write_bytes(b"untouched")
                            (scenario.path / STAGE).chmod(0o600)
                        expected = scenario.after if new else scenario.before
                        adapter, error = self.fault(scenario, mode, outcome, expected)
                        self.check_reopen(scenario, expected)
                        if n in (2, 14):
                            self.assertEqual(adapter.write_calls, 1)
                            self.assertEqual(adapter.replace_calls, 0)
                            self.assertEqual(str(error), "revocation_write_progress")
                            status, reason = "FAIL", "intentional full-write-or-fail, no partial continuation"
                        else:
                            status, reason = "PASS", "native target/failure properties"
                    elif n in exits:
                        mode, new = exits[n]
                        self.child_exit(scenario, mode, scenario.after if new else scenario.before)
                        status = "UNOBSERVABLE" if n in (21, 24) else "PASS"
                        reason = "after-syscall cut; in-syscall crash unobservable" if n in (21, 24) else "actual child process exit"
                    else:
                        self.fail("unclassified_vector")
                    counts[status] += 1
                    print("PERIPH_FILE_SUCCESSOR", kind, vector["id"], status, reason, flush=True)
            self.assertEqual(counts, dict(PASS=13, FAIL=2, UNSUPPORTED=13, UNOBSERVABLE=2))
            print("PERIPH_FILE_SUMMARY", kind, json.dumps(counts, sort_keys=True), flush=True)


class PersistenceWire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        class Fixture(wire_fixtures.DeliveryFixture):
            pass
        cls.fixture_cls = Fixture
        Fixture.setUpClass()
        cls.addClassCleanup(Fixture.doClassCleanups)

    def setUp(self):
        self.f = self.fixture_cls("test_initial_sync_durable_ack_and_gap_reconciliation")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_receiver_write_fault_never_acknowledges(self):
        f = self.f
        f.sync()
        f.append()
        prior = (f.receiver_path / v.STATE).read_bytes()
        with patch.object(v, "os", FaultOS(f.receiver_path, "short")):
            with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
                f.sync()
        self.assertFalse(f.store.healthy)
        with self.assertRaises(t.AuthorityUnavailable):
            f.fence.generation()
        self.assertEqual(f.feed.inspect(limit())["acked"], 1)
        self.assertEqual((f.receiver_path / v.STATE).read_bytes(), prior)
        f.store.close()
        f.open_receiver()
        self.assertTrue(f.sync()["ready"])
        self.assertEqual(f.feed.inspect(limit())["acked"], 2)

    def test_sender_ack_write_fault_never_confirms(self):
        f = self.f
        f.sync()
        f.append()
        prior = (f.source_path / v.STATE).read_bytes()
        with patch.object(v, "os", FaultOS(f.source_path, "short")):
            with self.assertRaises((ValueError, OSError, t.AuthorityUnavailable)):
                f.sync()
        self.assertFalse(f.feed.healthy)
        self.assertFalse(f.fence.inspect()["ready"])
        self.assertEqual(f.store.snapshot()["checkpoint"]["sequence"], 2)
        self.assertEqual((f.source_path / v.STATE).read_bytes(), prior)
        f.store.close()
        f.feed.close()
        f.open_source()
        f.open_receiver()
        self.assertTrue(f.sync()["ready"])
        self.assertEqual(f.feed.inspect(limit())["acked"], 2)


if __name__ == "__main__":
    unittest.main()
