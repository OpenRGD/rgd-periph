"""E.3C.4C: observe current owner seams, not a shared transport implementation."""
import json
import os
from pathlib import Path
import socket
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "labs/independent_io"))
import parity as historical
from test_parity import ParityTests as OriginalSocketTests

d, t, h, m = historical.d, historical.t, historical.h, historical.m


class RealTrace:
    """Delegate real socket operations; inject only observed monotonic samples."""
    def __init__(self, conn, after=2.0):
        self.conn = conn
        self.tick = 1.0
        self.after = after
        self.calls = 0

    def settimeout(self, value):
        self.conn.settimeout(value)

    def recv(self, count):
        self.calls += 1
        raw = self.conn.recv(count)
        self.tick = self.after
        return raw

    def sendall(self, data):
        self.calls += 1
        self.conn.sendall(data)
        self.tick = self.after

    def shutdown(self, how):
        self.conn.shutdown(how)


class SuccessorIO(unittest.TestCase):
    def test_imports_are_actual_owner_sources(self):
        manager = Path(os.environ["MANAGER_CHECKOUT"]).resolve()
        core = Path(os.environ["CORE_CHECKOUT"]).resolve()
        import service_contract
        self.assertEqual(Path(m.__file__).resolve(),
                         manager / "src/rgd_module_manager/transport.py")
        self.assertEqual(Path(service_contract.__file__).resolve(),
                         core / "contracts/manager-service/v0.1.0/service_contract.py")
        self.assertEqual(Path(d.__file__).resolve(), ROOT / "authorization_candidate/revocation_delivery.py")
        self.assertEqual(Path(t.__file__).resolve(), ROOT / "authorization_candidate/transport.py")
        self.assertEqual(Path(h.__file__).resolve(), ROOT / "services/peripheral-manager/host_broker.py")

    def test_manager_unchanged_frozen_34_exact_read_observations(self):
        vectors = json.loads(historical.VECTORS.read_text())["io_vectors"]
        rows = [historical.read_row("MANAGER_EXACT", v) for v in vectors]
        expected = historical.expected_classes()
        self.assertEqual(len(rows), 34)
        for row in rows:
            self.assertEqual(row["classification"], expected[(row["profile"], row["id"])])
            print("CURRENT_MANAGER_READ", row["id"], row["classification"], flush=True)
        self.assertEqual(historical.counts(rows),
                         dict(PASS=11, FAIL=7, UNSUPPORTED=16, UNOBSERVABLE=0))

    def test_manager_and_legacy_host_frozen_16_send_observations(self):
        profiles = ("PERIPH_HOST", "MANAGER_READ")
        rows = [historical.send_row(p, c) for p in profiles for c in historical.SEND_CASES]
        expected = historical.expected_classes()
        self.assertEqual(len(rows), 16)
        for row in rows:
            self.assertEqual(row["classification"], expected[(row["profile"], row["id"])])
            print("CURRENT_LEGACY_SEND", row["profile"], row["id"], row["classification"], flush=True)
        self.assertEqual(historical.counts(rows),
                         dict(PASS=10, FAIL=4, UNSUPPORTED=0, UNOBSERVABLE=2))

    def test_actual_late_or_regressed_exact_read(self):
        for after in (2.0, 0.9):
            for name, fn, module in (("PERIPH_DENY", d._read_exact, t),
                                     ("MANAGER_SHARED_EXACT", m.exact, m)):
                with self.subTest(profile=name, tick=after):
                    left, right = socket.socketpair()
                    with left, right:
                        left.sendall(b"abcd")
                        trace = RealTrace(right, after)
                        with patch.object(module, "time", SimpleNamespace(monotonic=lambda: trace.tick)):
                            if name == "PERIPH_DENY":
                                error = TimeoutError if after == 2.0 else t.ReviewError
                                with self.assertRaises(error):
                                    fn(trace, 4, 2.0)
                                outcome = "REFUSED"
                            else:
                                self.assertEqual(fn(trace, 4, 2.0), b"abcd")
                                outcome = "LOCAL_BYTES_RETURNED"
                        self.assertEqual(trace.calls, 1)
                        print("REAL_EXACT", name, after, outcome, flush=True)

    def test_actual_late_lf_read(self):
        for name, fn, module in (("PERIPH_REVIEW", t.read_frame, t),
                                 ("PERIPH_HOST", h.read_frame, h)):
            left, right = socket.socketpair()
            with left, right:
                left.sendall(b'{"sample":1}\n')
                trace = RealTrace(right)
                with patch.object(module, "time", SimpleNamespace(monotonic=lambda: trace.tick)):
                    if name == "PERIPH_REVIEW":
                        with self.assertRaises(TimeoutError):
                            fn(trace, 2.0)
                        outcome = "REFUSED"
                    else:
                        self.assertEqual(fn(trace, 2.0), b'{"sample":1}\n')
                        outcome = "LOCAL_BYTES_RETURNED"
                self.assertEqual(trace.calls, 1)
                print("REAL_LF", name, outcome, flush=True)

    def test_actual_late_send_retains_uncertain_delivery(self):
        for name, (send, module, payload, frame, half_close) in historical.SENDERS.items():
            left, right = socket.socketpair()
            with left, right:
                trace = RealTrace(left)
                with patch.object(module, "time", SimpleNamespace(monotonic=lambda: trace.tick)):
                    if name in ("PERIPH_REVIEW", "PERIPH_DENY"):
                        with self.assertRaises(TimeoutError):
                            send(trace, payload, 2.0)
                        outcome = "REFUSED_AFTER_LOCAL_SEND"
                    else:
                        send(trace, payload, 2.0)
                        outcome = "LOCAL_RETURN"
                self.assertEqual(trace.calls, 1)
                right.settimeout(1)
                if not half_close:
                    left.shutdown(socket.SHUT_WR)
                parts = []
                while True:
                    part = right.recv(4096)
                    if not part:
                        break
                    parts.append(part)
                self.assertEqual(b"".join(parts), frame)
                print("REAL_LATE_SEND", name, outcome, "PEER_DELIVERY_NOT_INFERRED", flush=True)


if __name__ == "__main__":
    # Retain actual socket tests whose semantics are unchanged. Do NOT run the
    # historical classification expectations on changed PERIPH implementations.
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SuccessorIO)
    retained = ("test_real_exact_fragmented_bytes", "test_real_partial_eof",
                "test_real_silence_timeout", "test_real_profile_frame_roundtrips",
                "test_real_length_oversize_denied_without_body_read",
                "test_real_manager_requires_eof_and_no_trailing_byte",
                "test_real_deny_multiple_frames_not_manager_eof_profile",
                "test_real_partial_delivery_after_error_no_retry",
                "test_actual_manager_peer_uid_is_os_identity_only")
    suite.addTests(OriginalSocketTests(name) for name in retained)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() and result.testsRun == 15 else 1)
