"""Independent actual socket tests and deterministic characterization guards."""
import json
import os
from pathlib import Path
import socket
import struct
import time
import unittest

import parity as p

class CappedSocket:
    """Force actual fragmented reads; all calls delegated to a real socket."""
    def __init__(self,conn,cap):
        self.conn,self.cap,self.calls=conn,cap,0
    def settimeout(self,value):
        self.conn.settimeout(value)
    def recv(self,n):
        self.calls+=1
        return self.conn.recv(min(n,self.cap))

class PartialFailure:
    """Controlled fault after sending an exact prefix over a real socket."""
    def __init__(self,conn):
        self.conn,self.attempts=conn,0
    def settimeout(self,value):
        self.conn.settimeout(value)
    def sendall(self,raw):
        self.attempts+=1
        self.conn.sendall(raw[:2])
        raise OSError("injected_after_prefix")
    def shutdown(self,how):
        self.conn.shutdown(how)

class ParityTests(unittest.TestCase):
    def test_exact_frozen_characterization(self):
        report=p.rows()
        self.assertEqual(len(report),100)
        actual={(r["profile"],r["id"]):r["classification"] for r in report}
        self.assertEqual(len(actual),100)
        self.assertEqual(actual,p.expected_classes())
        self.assertEqual(p.counts(report),dict(PASS=44,FAIL=20,UNSUPPORTED=32,UNOBSERVABLE=4))

    def test_observed_raw_read_late_success_not_reclassified(self):
        data=json.loads(p.VECTORS.read_text())
        for profile in p.READERS:
            for i in (13,15):
                r=p.read_row(profile,data["io_vectors"][i])
                self.assertEqual(r["classification"],"FAIL")
                self.assertEqual(r["observed"]["status"],"OK")
                self.assertEqual(r["observed"]["data_hex"],"01020304")

    def test_write_postcheck_distinct(self):
        for profile in p.SENDERS:
            r=p.send_row(profile,p.SEND_CASES[2])
            self.assertEqual(r["classification"],"PASS" if profile=="PERIPH_DENY" else "FAIL")
            self.assertEqual(r["sendall_attempts"],1)
            self.assertTrue(r["frame_exact"])

    def test_no_progress_invented_for_failed_sendall(self):
        for profile in p.SENDERS:
            r=p.send_row(profile,p.SEND_CASES[-1])
            self.assertEqual(r["classification"],"UNOBSERVABLE")
            self.assertIsNone(r["confirmed_bytes"])
            self.assertFalse(r["progress_observable"])

    def test_real_exact_fragmented_bytes(self):
        for profile,(fn,_) in p.READERS.items():
            with self.subTest(profile=profile):
                left,right=socket.socketpair()
                with left,right:
                    left.sendall(b"\x00\xff\x80\n")
                    reader=CappedSocket(right,1)
                    self.assertEqual(fn(reader,4,time.monotonic()+1),b"\x00\xff\x80\n")
                    self.assertEqual(reader.calls,4)

    def test_real_partial_eof(self):
        for profile,(fn,_) in p.READERS.items():
            with self.subTest(profile=profile):
                left,right=socket.socketpair()
                with left,right:
                    left.sendall(b"x")
                    left.shutdown(socket.SHUT_WR)
                    with self.assertRaises((p.d.DeliveryError,p.m.TransportError)) as cm:
                        fn(right,2,time.monotonic()+1)
                    self.assertEqual(p.status(cm.exception),"TRUNCATED")

    def test_real_silence_timeout(self):
        for profile,(fn,_) in p.READERS.items():
            with self.subTest(profile=profile):
                left,right=socket.socketpair()
                with left,right:
                    with self.assertRaises(TimeoutError):
                        fn(right,1,time.monotonic()+0.05)

    def test_real_profile_frame_roundtrips(self):
        for profile,(fn,_,payload,frame,half_close) in p.SENDERS.items():
            with self.subTest(profile=profile):
                left,right=socket.socketpair()
                with left,right:
                    fn(left,payload,time.monotonic()+1)
                    if profile=="PERIPH_REVIEW":
                        result=p.t.read_frame(right,time.monotonic()+1)
                    elif profile=="PERIPH_DENY":
                        result=p.d.receive(right,time.monotonic()+1)
                    elif profile=="PERIPH_HOST":
                        result=p.h.read_frame(right,time.monotonic()+1)
                    else:
                        result=p.m.receive(right,time.monotonic()+1)
                    self.assertEqual(result,payload)

    def test_real_length_oversize_denied_without_body_read(self):
        for fn,cap in ((p.d.receive,p.d.MAX_FRAME),(p.m.receive,p.m.MAX_FRAME)):
            left,right=socket.socketpair()
            with left,right:
                left.sendall(struct.pack("!I",cap+1))
                reader=CappedSocket(right,4)
                with self.assertRaises((p.d.DeliveryError,p.m.TransportError)):
                    fn(reader,time.monotonic()+1)
                self.assertEqual(reader.calls,1)

    def test_real_manager_requires_eof_and_no_trailing_byte(self):
        left,right=socket.socketpair()
        with left,right:
            left.sendall(p.FRAME+b"x")
            left.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(p.m.TransportError,"FRAME_TRAILING_BYTES"):
                p.m.receive(right,time.monotonic()+1)

    def test_real_deny_multiple_frames_not_manager_eof_profile(self):
        left,right=socket.socketpair()
        with left,right:
            p.d.send(left,{"sample":1},time.monotonic()+1)
            p.d.send(left,{"sample":2},time.monotonic()+1)
            self.assertEqual(p.d.receive(right,time.monotonic()+1),{"sample":1})
            self.assertEqual(p.d.receive(right,time.monotonic()+1),{"sample":2})

    def test_real_partial_delivery_after_error_no_retry(self):
        for profile,(fn,_,payload,frame,_) in p.SENDERS.items():
            with self.subTest(profile=profile):
                left,right=socket.socketpair()
                with left,right:
                    faulty=PartialFailure(left)
                    with self.assertRaises(OSError):
                        fn(faulty,payload,time.monotonic()+1)
                    self.assertEqual(faulty.attempts,1)
                    right.settimeout(1)
                    self.assertEqual(right.recv(2),frame[:2])
                    left.shutdown(socket.SHUT_WR)
                    self.assertEqual(right.recv(1),b"")

    def test_actual_manager_peer_uid_is_os_identity_only(self):
        left,right=socket.socketpair()
        with left,right:
            self.assertEqual(p.m.peer_uid(left),os.geteuid())
            self.assertEqual(p.m.peer_uid(right),os.geteuid())

if __name__=="__main__":
    unittest.main(verbosity=2)
