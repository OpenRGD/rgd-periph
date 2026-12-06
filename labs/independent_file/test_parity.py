"""Actual owner stores and process exits, no new recovery implementation."""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

import parity as p
from authorization_candidate import durable_revocation as v
from authorization_candidate import revocation_delivery as delivery
from test_durable_revocation import make_binding,FixtureReader,checkpoint

d,r,l=p.d,p.r,p.l

def fixture(name,module_path):
    spec=importlib.util.spec_from_file_location(name,module_path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.Fixture

TrustFixture=fixture("_periph_d2_fixture",d.ROOT/"conformance.py")
RegistrationFixture=fixture("_periph_registration_fixture",l.ROOT.parent.parent/"durable-witness-registration/v0.1.0/conformance.py")
LedgerFixture=fixture("_periph_ledger_fixture",l.ROOT/"conformance.py")
DENIAL=("grant","fixture-policy","fixture-persistence-grant")
BOUNDARIES=("BEFORE_REPLACE","AFTER_REPLACE","AFTER_OWNER_RETURN")

class CrashHook:
    def __init__(self,phase,emit):
        self.phase,self.emit=phase,emit
    def __getattr__(self,name):
        return getattr(os,name)
    def replace(self,*args,**kw):
        if self.phase=="BEFORE_REPLACE":
            p.die(self.emit,"BEFORE_REPLACE")
        result=os.replace(*args,**kw)
        self.emit("OWNER_REPLACE_OK")
        return result
    def fsync(self,fd):
        if self.phase=="AFTER_REPLACE" and stat.S_ISDIR(os.fstat(fd).st_mode):
            p.die(self.emit,"BEFORE_DIRECTORY_SYNC")
        return os.fsync(fd)

def crash(module,phase,operation):
    def child(emit):
        # The caller constructs/open handle before injecting commit faults.
        def invoke(fn):
            with patch.object(module,"os",CrashHook(phase,emit)):
                fn()
            emit("OWNER_METHOD_RETURNED")
            p.die(emit,"BEFORE_CALLER_RECEIPT")
        operation(invoke)
    return p.child_run(child)

class PersistenceTests(unittest.TestCase):
    def assert_crash(self,result,phase):
        code,events=result
        self.assertEqual(code,p.EXIT_CODE)
        self.assertFalse(any(x["event"] in ("CALLER_RETURN","CALLER_ERROR") for x in events))
        expected={"BEFORE_REPLACE":"BEFORE_REPLACE","AFTER_REPLACE":"BEFORE_DIRECTORY_SYNC",
                  "AFTER_OWNER_RETURN":"BEFORE_CALLER_RECEIPT"}[phase]
        self.assertEqual([x["phase"] for x in events if x["event"]=="PROCESS_EXIT"],[expected])
        if phase=="AFTER_OWNER_RETURN":
            self.assertTrue(any(x["event"]=="OWNER_METHOD_RETURNED" for x in events))

    def test_exact_frozen_characterization(self):
        report=p.rows()
        p.check_report(report)
        self.assertEqual(p.counts(report),dict(PASS=44,FAIL=28,UNSUPPORTED=40,UNOBSERVABLE=8))

    def test_short_write_and_cleanup_differences_not_promoted(self):
        rows=json.loads(p.VECTORS.read_text())["file_vectors"]
        for profile in p.PROFILES:
            short=p.classify(profile,rows[1])
            self.assertEqual(short["classification"],"FAIL")
            self.assertEqual(short["observed"]["target"],"OTHER")
            self.assertTrue(short["observed"]["caller_return"])
            cleanup=p.classify(profile,rows[17])
            self.assertEqual(cleanup["classification"],"FAIL")
            self.assertEqual(cleanup["observed"]["target"],"OLD")
            error=next(x for x in cleanup["observed"]["events"] if x["event"]=="CALLER_ERROR")
            self.assertEqual(error["code"],"fixture:CLEANUP")

    def test_collision_preserves_exact_foreign_stage(self):
        vector=json.loads(p.VECTORS.read_text())["file_vectors"][10]
        for profile in p.PROFILES:
            row=p.classify(profile,vector)
            self.assertEqual(row["classification"],"PASS")
            self.assertEqual(row["observed"]["stage"],"COLLISION")

    def test_process_loss_after_local_sync_not_caller_receipt(self):
        vector=json.loads(p.VECTORS.read_text())["file_vectors"][25]
        for profile in p.PROFILES:
            row=p.classify(profile,vector)
            self.assertEqual(row["classification"],"PASS")
            self.assertFalse(row["observed"]["caller_return"])
            self.assertEqual(row["observed"]["target"],"NEW_EXACT")

    def test_actual_receiver_store_pending_denial_reopen(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"receiver";binding=make_binding()
                v.RevocationStore.initialize(path,binding)
                with v.RevocationStore(path,binding) as store:
                    old=store.snapshot()
                new=dict(old,generation=old["generation"]+1,revoked=v.rows({DENIAL}),pending=True)
                def operation(invoke):
                    with v.RevocationStore(path,binding) as store:
                        invoke(lambda:store.commit(new))
                self.assert_crash(crash(v,phase,operation),phase)
                with v.RevocationStore(path,binding) as store:
                    self.assertEqual(store.snapshot(),old if phase=="BEFORE_REPLACE" else new)
                    fence=v.DurableFence(store,FixtureReader(checkpoint(binding)))
                    self.assertFalse(fence.inspect()["ready"])
                    self.assertEqual(v.keys(store.snapshot()["revoked"]),set() if phase=="BEFORE_REPLACE" else {DENIAL})
                # No caller receipt and no automatic new checkpoint or READY.
                print("OWNER_CRASH receiver "+phase+" PASS")

    def test_actual_feed_append_reopen_no_ack(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"feed";binding=make_binding()
                delivery.FeedStore.initialize(path,binding)
                def operation(invoke):
                    with delivery.FeedStore(path,binding) as feed:
                        invoke(lambda:feed.append_denial(*DENIAL,time.monotonic()+3))
                self.assert_crash(crash(v,phase,operation),phase)
                with delivery.FeedStore(path,binding) as feed:
                    got=feed.inspect(time.monotonic()+3)
                    self.assertEqual(got["head"]["sequence"],1 if phase=="BEFORE_REPLACE" else 2)
                    self.assertEqual(got["acked"],0)
                    self.assertIs(got["grants_authority"],False)
                    cp=feed.offer(None,time.monotonic()+3)
                    self.assertEqual(v.keys(cp["revoked"]),set() if phase=="BEFORE_REPLACE" else {DENIAL})
                print("OWNER_CRASH feed_append "+phase+" PASS")

    def test_actual_feed_ack_commit_no_remote_confirmation(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp)/"feed";binding=make_binding()
                delivery.FeedStore.initialize(path,binding)
                with delivery.FeedStore(path,binding) as feed:
                    cp=feed.append_denial(*DENIAL,time.monotonic()+3)
                    committed=delivery.reference(cp)
                def operation(invoke):
                    with delivery.FeedStore(path,binding) as feed:
                        invoke(lambda:feed.acknowledge(committed,time.monotonic()+3))
                self.assert_crash(crash(v,phase,operation),phase)
                with delivery.FeedStore(path,binding) as feed:
                    got=feed.inspect(time.monotonic()+3)
                    self.assertEqual(got["acked"],0 if phase=="BEFORE_REPLACE" else committed["sequence"])
                    self.assertIs(got["grants_authority"],False)
                # The test invokes the trusted store API, not a wire ACK;
                # the child never confirms to any remote peer.
                print("OWNER_CRASH feed_ack "+phase+" PASS")

    def reopen_core(self,phase,path,module,open_fn,oldpin,newpin,oldbytes,newbytes,check):
        before=phase=="BEFORE_REPLACE"
        stage=path/module.PENDING
        self.assertEqual((path/module.STATE).read_bytes(),oldbytes if before else newbytes)
        self.assertEqual(stage.exists(),before)
        with self.assertRaises(d.TrustReviewError):
            with open_fn(newpin if before else oldpin):
                self.fail("wrong independent pin accepted")
        self.assertEqual(stage.exists(),before,"wrong pin must not clean stage")
        with open_fn(oldpin if before else newpin) as handle:
            check(handle,before)
            self.assertFalse(stage.exists())
        self.assertEqual((path/module.STATE).read_bytes(),oldbytes if before else newbytes)

    def test_actual_core_trust_store_process_exit_and_external_pin(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                path=Path(tmp).resolve()/"trust";f=TrustFixture()
                oldpin=f.initialize(path)["state_sha256"]
                oldbytes=f.state_bytes(f.first);cp=f.successor("REVOKED")
                newbytes=f.state_bytes(cp);newpin=d.digest(newbytes)
                def open_fn(pin):return f.open(path,pin)
                def operation(invoke):
                    with open_fn(oldpin) as store:
                        invoke(lambda:f.reconcile(store,cp,oldpin,projection=None))
                self.assert_crash(crash(d,phase,operation),phase)
                def check(store,before):
                    got=store.inspect()
                    self.assertEqual(got["checkpoint_state"],"ACTIVE" if before else "REVOKED")
                    self.assertIs(got["current_authority_verified"],False)
                    self.assertIs(got["grants_authority"],False)
                self.reopen_core(phase,path,d,open_fn,oldpin,newpin,oldbytes,newbytes,check)
                print("OWNER_CRASH core_trust "+phase+" PASS")

    def test_actual_core_registration_process_exit_and_external_pin(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve();path=root/"registry";control=root/"control"
                f=RegistrationFixture();config,genesis=f.compile()
                oldpin=f.init(path)["state_sha256"];oldbytes=(path/r.STATE).read_bytes()
                ctrlpin=f.init(control)["state_sha256"]
                self.assertEqual(ctrlpin,oldpin)
                with f.open(control,ctrlpin) as book:
                    newpin=f.register(book,config,genesis,ctrlpin)["state_sha256"]
                newbytes=(control/r.STATE).read_bytes()
                self.assertNotEqual(oldpin,newpin)
                def open_fn(pin):return f.open(path,pin)
                def operation(invoke):
                    with open_fn(oldpin) as book:
                        invoke(lambda:f.register(book,config,genesis,oldpin))
                self.assert_crash(crash(r,phase,operation),phase)
                def check(book,before):
                    got=book.inspect()
                    self.assertEqual(got["revision"],0 if before else 1)
                    self.assertIs(got["grants_authority"],False)
                self.reopen_core(phase,path,r,open_fn,oldpin,newpin,oldbytes,newbytes,check)
                print("OWNER_CRASH core_registration "+phase+" PASS")

    def test_actual_core_ledger_process_exit_and_external_pin(self):
        for phase in BOUNDARIES:
            with self.subTest(phase=phase),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp).resolve();f=LedgerFixture(root)
                path=f.path;oldpin=f.init()["ledger_state_sha256"];oldbytes=f.bytes()
                cp=f.successor("REVOKED")
                # Independently prepared successful local control before fault.
                f.path=root/"control-ledger"
                try:
                    ctrlpin=f.init()["ledger_state_sha256"]
                    self.assertEqual(ctrlpin,oldpin)
                    with f.open(ctrlpin) as store:
                        newpin=f.append(store,cp,ctrlpin)["ledger_state_sha256"]
                    newbytes=f.bytes()
                finally:
                    f.path=path
                self.assertNotEqual(oldpin,newpin)
                def operation(invoke):
                    with f.open(oldpin) as store:
                        invoke(lambda:f.append(store,cp,oldpin))
                self.assert_crash(crash(l,phase,operation),phase)
                def check(store,before):
                    got=store.inspect()
                    self.assertEqual(got["head_sequence"],1 if before else 2)
                    self.assertEqual(got["head_declared_state"],"ACTIVE" if before else "REVOKED")
                    self.assertIs(got["current_authority_verified"],False)
                    self.assertIs(got["witness_durable_verified"],False)
                    self.assertIs(got["grants_authority"],False)
                self.reopen_core(phase,path,l,f.open,oldpin,newpin,oldbytes,newbytes,check)
                print("OWNER_CRASH core_ledger "+phase+" PASS")

if __name__=="__main__":
    unittest.main(verbosity=2)
