"""Independent PERIPH successor observations for the actual Manager #10 source.

Reuse PERIPH #15 ReadTrace and the frozen framed-write observer. Do not import
Manager's own expected-result observer or change any historic vector.
"""
import json
import os
from pathlib import Path
import socket
import struct
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "authorization_candidate/tests"))
sys.path.insert(0, str(ROOT / "labs/independent_io"))
from test_bounded_io import ReadTrace, UNSUPPORTED
import parity as frozen

m = frozen.m


def status(error):
    if isinstance(error, m.TransportError):
        return {"FRAME_TRUNCATED": "TRUNCATED",
                "SOCKET_DEADLINE": "DEADLINE_EXPIRED"}.get(str(error), str(error))
    if isinstance(error, TimeoutError):
        return "DEADLINE_EXPIRED"
    if isinstance(error, InterruptedError):
        return "INTERRUPTED"
    if isinstance(error, OSError):
        return "IO_ERROR"
    return "UNCLASSIFIED"


class Wire:
    def __init__(self, conn, stage, after):
        self.conn, self.stage, self.after = conn, stage, after
        self.tick = 1.0
        self.reads = self.sends = self.shutdowns = 0

    def settimeout(self, value):
        self.conn.settimeout(value)

    def recv(self, count):
        raw = self.conn.recv(count)
        self.reads += 1
        if self.stage == "read" or (self.stage == "eof" and raw == b""):
            self.tick = self.after
        return raw

    def sendall(self, raw):
        self.sends += 1
        self.conn.sendall(raw)
        if self.stage == "send":
            self.tick = self.after

    def shutdown(self, how):
        self.shutdowns += 1
        self.conn.shutdown(how)
        if self.stage == "shutdown":
            self.tick = self.after


class ManagerSuccessor(unittest.TestCase):
    def clock(self, stream):
        return patch.object(m, "time", SimpleNamespace(monotonic=lambda: stream.tick))

    def test_exact_owner_import(self):
        manager = Path(os.environ["MANAGER_CHECKOUT"]).resolve()
        core = Path(os.environ["CORE_CHECKOUT"]).resolve()
        import service_contract
        self.assertEqual(Path(m.__file__).resolve(), manager / "src/rgd_module_manager/transport.py")
        self.assertEqual(Path(service_contract.__file__).resolve(),
                         core / "contracts/manager-service/v0.1.0/service_contract.py")

    def test_frozen_reads_with_existing_periph_successor_observer(self):
        vectors = json.loads(frozen.VECTORS.read_text())["io_vectors"]
        counts = dict(PASS=0, FAIL=0, UNSUPPORTED=0)
        self.assertEqual(len(vectors), 34)
        for vector in vectors:
            ident, q = vector["id"], vector["request"]
            with self.subTest(id=ident):
                if q["operation"] != "READ" or ident in UNSUPPORTED:
                    counts["UNSUPPORTED"] += 1
                    continue
                stream = ReadTrace(vector)
                with patch.object(m, "time", SimpleNamespace(monotonic=stream.monotonic)):
                    try:
                        raw = m.exact(stream, q["size"], int(q["deadline_ns"])/1e9)
                        outcome = "OK"
                    except (ValueError, OSError) as exc:
                        raw, outcome = None, status(exc)
                obs = dict(status=outcome, confirmed=stream.confirmed, attempts=stream.attempts,
                           data_hex=raw.hex() if raw is not None else None)
                expected = {key: vector["expected"][key] for key in obs}
                counts["PASS" if obs == expected else "FAIL"] += 1
                self.assertEqual(obs, expected)
                if ident == "IO-15":
                    self.assertIn(110, stream.samples)
                    self.assertIn(109, stream.samples)
                    self.assertLess(stream.samples.index(110), stream.samples.index(109))
                    self.assertEqual(stream.attempts, 1)
                print("MANAGER_SUCCESSOR_READ", ident, outcome, flush=True)
        self.assertEqual(counts, dict(PASS=18, FAIL=0, UNSUPPORTED=16))
        print("MANAGER_SUCCESSOR_READ_COUNTS", json.dumps(counts, sort_keys=True), flush=True)

    def test_original_framed_send_observer(self):
        rows = [frozen.send_row("MANAGER_READ", case) for case in frozen.SEND_CASES]
        self.assertEqual(len(rows), 8)
        counts = frozen.counts(rows)
        self.assertEqual(counts, dict(PASS=7, FAIL=0, UNSUPPORTED=0, UNOBSERVABLE=1))
        self.assertEqual(rows[-1]["classification"], "UNOBSERVABLE")
        self.assertIsNone(rows[-1]["confirmed_bytes"])
        print("MANAGER_SUCCESSOR_SEND_COUNTS", json.dumps(counts, sort_keys=True), flush=True)

    def test_real_final_read_late_or_regressed(self):
        for after in (2.0, 2.1, 0.9):
            left, right = socket.socketpair()
            with left, right:
                left.sendall(b"abcd")
                stream = Wire(right, "read", after)
                with self.clock(stream), self.assertRaisesRegex(m.TransportError,
                        "CLOCK_INVALID" if after < 1 else "SOCKET_DEADLINE"):
                    m.exact(stream, 4, 2.0)
                self.assertEqual(stream.reads, 1)

    def test_real_late_eof_is_not_frame_completion(self):
        for after in (2.0, 0.9):
            left, right = socket.socketpair()
            with left, right:
                left.sendall(struct.pack("!I", 2) + b"ok")
                left.shutdown(socket.SHUT_WR)
                stream = Wire(right, "eof", after)
                with self.clock(stream), self.assertRaisesRegex(m.TransportError,
                        "CLOCK_INVALID" if after < 1 else "SOCKET_DEADLINE"):
                    m.receive(stream, 2.0)
                self.assertEqual(stream.reads, 3)

    def test_real_late_send_and_half_close_never_retry(self):
        for stage in ("send", "shutdown"):
            for after in (2.0, 0.9):
                left, right = socket.socketpair()
                with left, right:
                    stream = Wire(left, stage, after)
                    with self.clock(stream), self.assertRaisesRegex(m.TransportError,
                            "CLOCK_INVALID" if after < 1 else "SOCKET_DEADLINE"):
                        m.send(stream, b"ok", 2.0)
                    self.assertEqual(stream.sends, 1)
                    self.assertEqual(stream.shutdowns, int(stage == "shutdown"))
                    if stage == "send":
                        left.shutdown(socket.SHUT_WR)  # test cleanup only
                    right.settimeout(1)
                    chunks = []
                    while True:
                        raw = right.recv(64)
                        if not raw:
                            break
                        chunks.append(raw)
                    self.assertEqual(b"".join(chunks), struct.pack("!I", 2)+b"ok")

    def test_real_success_and_no_trailing_frame(self):
        left, right = socket.socketpair()
        with left, right:
            m.send(left, b"ok", time.monotonic()+2)
            self.assertEqual(m.receive(right, time.monotonic()+2), b"ok")
        left, right = socket.socketpair()
        with left, right:
            left.sendall(struct.pack("!I", 2)+b"ok"+"x".encode())
            left.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(m.TransportError, "FRAME_TRAILING_BYTES"):
                m.receive(right, time.monotonic()+2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
