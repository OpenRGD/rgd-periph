"""Current PERIPH I/O successor characterization; frozen vectors unchanged."""
import json
from pathlib import Path
import socket
import struct
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from authorization_candidate import revocation_delivery as d
from authorization_candidate import transport as t

ROOT = Path(__file__).resolve().parents[2]
UNSUPPORTED = {"IO-05", "IO-07", "IO-09", "IO-30", "IO-31"}


def classification(error):
    if isinstance(error, TimeoutError):
        return "DEADLINE_EXPIRED"
    if isinstance(error, InterruptedError):
        return "INTERRUPTED"
    if isinstance(error, OSError):
        return "IO_ERROR"
    if isinstance(error, t.ReviewError):
        return {"invalid_delivery_count": "INVALID_INPUT",
                "incomplete_delivery_frame": "TRUNCATED",
                "invalid_io_clock": "CLOCK_INVALID",
                "invalid_io_progress": "IO_CONTRACT"}.get(str(error), "UNCLASSIFIED")
    return "UNCLASSIFIED"


class ReadTrace:
    """Deterministic before/after sampling for the *successor* frame budget."""
    def __init__(self, vector):
        self.steps = vector["steps"]
        self.attempts = self.confirmed = 0
        self.tick = int(vector["request"]["start_ns"])
        self.samples = []
        self.timeout_calls = []
        # The actual seam reads twice before recv (timeout + final check),
        # once on successful return. A fault terminates without a post sample.
        self.clock = []
        for step in self.steps:
            before = int(step["before_ns"])
            self.clock.extend([before, before])
            if step["event"] in ("PROGRESS", "EOF"):
                self.clock.append(int(step["after_ns"]))
        self.clock = iter(self.clock)

    def monotonic(self):
        self.tick = next(self.clock, self.tick)
        self.samples.append(self.tick)
        return self.tick / 1e9

    def settimeout(self, value):
        self.timeout_calls.append(value)

    def recv(self, count):
        step = self.steps[self.attempts]
        self.attempts += 1
        event = step["event"]
        if event == "PROGRESS":
            try:
                raw = bytes.fromhex(step["value"])
            except ValueError:
                return step["value"]
            if 0 < len(raw) <= count:
                self.confirmed += len(raw)
            return raw
        if event == "EOF":
            return b""
        if event == "TIMEOUT":
            raise TimeoutError("injected")
        if event == "INTERRUPTED":
            raise InterruptedError("injected")
        if event == "ERROR":
            raise OSError("injected")
        raise AssertionError("unexpected recv")


class Stream:
    def __init__(self, chunks=(), *, start=1.0, end=1.0, send_error=None):
        self.tick, self.end = start, end
        self.chunks = iter(chunks)
        self.sent, self.timeouts = [], []
        self.send_error = send_error
        self.attempts = 0

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, count):
        self.attempts += 1
        chunk, self.tick = next(self.chunks)
        return chunk

    def sendall(self, raw):
        self.sent.append(raw)
        self.tick = self.end
        if self.send_error is not None:
            raise self.send_error


class BoundedIO(unittest.TestCase):
    def clock(self, stream):
        return patch.object(t, "time", SimpleNamespace(monotonic=lambda: stream.tick))

    def test_frozen_34_read_vectors_current_seam(self):
        vectors = json.loads((ROOT / "docs/portable-leaf-vectors-2026-12-01.json").read_text())["io_vectors"]
        counts = {"PASS": 0, "FAIL": 0, "UNSUPPORTED": 0}
        for vector in vectors:
            ident, q = vector["id"], vector["request"]
            with self.subTest(id=ident):
                if q["operation"] != "READ" or ident in UNSUPPORTED:
                    counts["UNSUPPORTED"] += 1
                    print("SUCCESSOR_IO", ident, "UNSUPPORTED")
                    continue
                stream = ReadTrace(vector)
                with patch.object(t, "time", SimpleNamespace(monotonic=stream.monotonic)):
                    try:
                        raw = d._read_exact(stream, q["size"], int(q["deadline_ns"])/1e9)
                        status = "OK"
                    except (ValueError, OSError) as exc:
                        raw, status = None, classification(exc)
                obs = dict(status=status, confirmed=stream.confirmed, attempts=stream.attempts,
                           data_hex=raw.hex() if raw is not None else None)
                expected = {key: vector["expected"][key] for key in obs}
                counts["PASS" if obs == expected else "FAIL"] += 1
                print("SUCCESSOR_IO", ident, json.dumps(obs, sort_keys=True))
                self.assertEqual(obs, expected)
        self.assertEqual(counts, {"PASS": 18, "FAIL": 0, "UNSUPPORTED": 16})

    def test_native_count_cap_and_invalid_deadlines_before_io(self):
        for count in (0, -1, True, 1.0, d.MAX_FRAME+1):
            stream = Stream()
            with self.clock(stream), self.assertRaisesRegex(d.DeliveryError, "invalid_delivery_count"):
                d._read_exact(stream, count, 2.0)
            self.assertEqual(stream.attempts, 0)
            self.assertEqual(stream.timeouts, [])
        for limit in (float("nan"), float("inf"), -1, True, "2", 10**400):
            stream = Stream()
            with self.clock(stream), self.assertRaisesRegex(t.ReviewError, "invalid_io_clock"):
                d._read_exact(stream, 1, limit)
            self.assertEqual(stream.timeouts, [])

    def test_bad_clock_samples_fail_closed(self):
        for tick in (float("nan"), float("inf"), -1, True, "1"):
            stream = Stream(start=tick)
            with self.clock(stream), self.assertRaisesRegex(t.ReviewError, "invalid_io_clock"):
                d._read_exact(stream, 1, 2.0)
            self.assertEqual(stream.attempts, 0)

    def test_timeout_configuration_itself_cannot_hide_expiry(self):
        stream = Stream()
        def configure(value):
            stream.tick = 2.0
        stream.settimeout = configure
        with self.clock(stream), self.assertRaises(TimeoutError):
            d._read_exact(stream, 1, 2.0)
        self.assertEqual(stream.attempts, 0)

    def test_review_frame_expiry_regression_and_invalid_progress(self):
        for chunks, error, message in (
            ([(b'{"x":1}\n', 2.0)], TimeoutError, "review_deadline"),
            ([(b'{"x":1}\n', 0.9)], t.ReviewError, "invalid_io_clock"),
            ([(bytearray(b'x'), 1.1)], t.ReviewError, "invalid_io_progress"),
            ([(b'x'*513, 1.1)], t.ReviewError, "invalid_io_progress"),
            ([(b'{', 1.1), (b'', 1.2)], t.ReviewError, "incomplete_review_frame"),
            ([(b'{}\n{}\n', 1.1)], t.ReviewError, "invalid_review_frame"),
        ):
            stream = Stream(chunks)
            with self.clock(stream), self.assertRaisesRegex(error, message):
                t.read_frame(stream, 2.0)

    def test_deny_header_payload_share_clock_and_size_limit(self):
        raw = b'{"x":1}'
        for chunks, error, msg in (
            ([(struct.pack("!I", len(raw)), 1.5), (raw, 1.4)], t.ReviewError, "invalid_io_clock"),
            ([(struct.pack("!I", len(raw)), 1.5), (raw, 2.0)], TimeoutError, "review_deadline"),
            ([(struct.pack("!I", d.MAX_FRAME+1), 1.1)], d.DeliveryError, "delivery_frame_limit"),
            ([(struct.pack("!I", 0), 1.1)], d.DeliveryError, "delivery_frame_limit"),
        ):
            stream = Stream(chunks)
            with self.clock(stream), self.assertRaisesRegex(error, msg):
                d.receive(stream, 2.0)
            self.assertEqual(stream.attempts, len(chunks))

    def test_parse_cannot_return_after_deadline(self):
        raw = b'{"x":1}'
        original = json.loads
        for reader, chunks in ((t.read_frame, [(raw+b"\n", 1.1)]),
                               (d.receive, [(struct.pack("!I", len(raw)), 1.1), (raw, 1.2)])):
            stream = Stream(chunks)
            def parse(*args, **kw):
                result = original(*args, **kw)
                stream.tick = 2.0
                return result
            with self.clock(stream), patch.object(json, "loads", side_effect=parse):
                with self.assertRaises(TimeoutError):
                    reader(stream, 2.0)

    def test_framed_send_profiles_16_rows(self):
        raw = b'{"sample":1}'
        cases = ((1, 1.1, None, "OK", 1), (2, 2, None, "DEADLINE_EXPIRED", 0),
                 (1, 2, None, "DEADLINE_EXPIRED", 1), (1, 2.1, None, "DEADLINE_EXPIRED", 1),
                 (1, 1.1, OSError("fault"), "IO_ERROR", 1),
                 (1, 1.1, TimeoutError("fault"), "DEADLINE_EXPIRED", 1),
                 (1, 1.1, InterruptedError("fault"), "INTERRUPTED", 1),
                 (1, 1.1, OSError("opaque partial"), "IO_ERROR", 1))
        for name, send, frame in (("PERIPH_REVIEW", t.send_frame, raw+b"\n"),
                                  ("PERIPH_DENY", d.send, struct.pack("!I", len(raw))+raw)):
            for idx, (start, end, fault, expected, attempts) in enumerate(cases, 1):
                with self.subTest(profile=name, case=idx):
                    stream = Stream(start=start, end=end, send_error=fault)
                    with self.clock(stream):
                        try:
                            send(stream, {"sample": 1}, 2.0)
                            observed = "OK"
                        except (ValueError, OSError) as exc:
                            observed = classification(exc)
                    self.assertEqual(observed, expected)
                    self.assertEqual(stream.sent, [frame]*attempts)
                    print("SUCCESSOR_SEND", name, idx, "UNOBSERVABLE" if idx == 8 else "PASS")

    def test_send_clock_regression_and_malformed_return(self):
        for send in (d.send, t.send_frame):
            stream = Stream(end=0.9)
            with self.clock(stream), self.assertRaisesRegex(t.ReviewError, "invalid_io_clock"):
                send(stream, {"x": 1}, 2.0)
            self.assertEqual(len(stream.sent), 1)
            stream = Stream()
            stream.sendall = lambda raw: len(raw)
            with self.clock(stream), self.assertRaisesRegex(t.ReviewError, "invalid_io_progress"):
                send(stream, {"x": 1}, 2.0)

    def test_real_socket_fragmentation_and_eof(self):
        left, right = socket.socketpair()
        with left, right:
            raw = b'{"x":1}'
            left.sendall(struct.pack("!I", len(raw))+raw)
            left.sendall(struct.pack("!I", len(raw))+raw)
            class Fragmented:
                def settimeout(self, value):
                    right.settimeout(value)
                def recv(self, n):
                    return right.recv(min(n, 2))
            self.assertEqual(d.receive(Fragmented(), time.monotonic()+2), {"x": 1})
            self.assertEqual(d.receive(Fragmented(), time.monotonic()+2), {"x": 1})
            left.sendall(b"ab")
            left.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(d.DeliveryError, "incomplete_delivery_frame"):
                d._read_exact(Fragmented(), 4, time.monotonic()+2)

    def test_real_socket_timeout_and_late_last_byte(self):
        left, right = socket.socketpair()
        with left, right:
            with self.assertRaises(TimeoutError):
                d._read_exact(right, 1, time.monotonic()+0.05)
            left.sendall(b"z")
            stream = Stream()
            class Late:
                def settimeout(self, value):
                    right.settimeout(value)
                def recv(self, count):
                    result = right.recv(count)
                    stream.tick = 2.0
                    return result
            with self.clock(stream), self.assertRaises(TimeoutError):
                d._read_exact(Late(), 1, 2.0)

    def test_real_socket_partial_send_failure_not_retried(self):
        for send in (d.send, t.send_frame):
            left, right = socket.socketpair()
            with left, right:
                calls = []
                class Partial:
                    def settimeout(self, value):
                        left.settimeout(value)
                    def sendall(self, raw):
                        calls.append(raw)
                        left.sendall(raw[:3])
                        raise OSError("induced opaque progress")
                with self.assertRaisesRegex(OSError, "induced opaque progress"):
                    send(Partial(), {"x": 1}, time.monotonic()+2)
                self.assertEqual(len(calls), 1)
                left.shutdown(socket.SHUT_WR)
                right.settimeout(2)
                self.assertEqual(right.recv(100), calls[0][:3])
                self.assertEqual(right.recv(100), b"")
