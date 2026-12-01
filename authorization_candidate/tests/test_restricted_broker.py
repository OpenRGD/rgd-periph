"""Actual owner status path, real TLS socketpair, entirely synthetic inputs."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from authorization_candidate import restricted_broker as r
from authorization_candidate import transport as t
import test_transport as fixtures

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services/peripheral-manager"))
import host_broker as h
import control_cli as cli

SERVICE = {"robot_id": "fixture-robot", "peripheral_id": "fixture-periph",
           "service_ref": "openrgd-fixture-periph.service",
           "device_by_path": "/dev/serial/by-path/fixture-not-real",
           "usb_vid_pid": "1a86:7523", "resource_lock": "fixture:exclusive"}


class Audit:
    def __init__(self, limit=16, fail_phase=None):
        self.records = []
        self.limit = limit
        self.fail_phase = fail_phase

    def append(self, record, deadline):
        t.remaining(deadline)
        if len(self.records) >= self.limit or record["phase"] == self.fail_phase:
            return False
        self.records.append(deepcopy(record))
        return True


class OwnerFixture(fixtures.TLSFixture):
    def setUp(self):
        self.calls = []
        self.raw_requests = []
        self.active = "active"
        self.manager_available = True

        def runner(argv, **kwargs):
            self.calls.append(list(argv))
            if argv[:3] != [h.SYSTEMCTL, "--user", "show"] or argv[3] != SERVICE["service_ref"]:
                raise AssertionError("unexpected host operation")
            self.assertFalse(kwargs.get("shell", False))
            return SimpleNamespace(returncode=0 if self.manager_available else 1,
                                   stdout=("LoadState=loaded\nActiveState=" + self.active +
                                           "\nUnitFileState=disabled\nSubState=running\n"),
                                   stderr="")

        # One real owner instance, with fake runner and device probe only.
        self.broker = h.Broker({"schema_version": h.ALLOWLIST_SCHEMA, "services": [deepcopy(SERVICE)]},
                               runner=runner)
        original = self.broker.process
        def observed_process(req, **kwargs):
            self.raw_requests.append(deepcopy(req))
            self.assertEqual(req["action"], "status")
            self.assertFalse(kwargs["may_dispatch"]())
            return original(req, **kwargs)
        self.broker.process = observed_process
        self.port = r.OwnerStatusPort(self.broker, "fixture-host")
        self.audit = Audit()
        self.probe = patch.object(h, "device_identity", return_value=("present", True))
        self.probe.start()
        self.addCleanup(self.probe.stop)
        self.dispatch = patch.object(h, "run_unit", side_effect=AssertionError("lifecycle prohibited"))
        self.dispatch_mock = self.dispatch.start()
        self.addCleanup(self.dispatch.stop)
        self.addCleanup(self.dispatch_mock.assert_not_called)

    def status_inputs(self, **changes):
        request, authority = self.inputs(**changes)
        request["schema_version"] = r.REQUEST
        return request, authority

    def exchange(self, request, authority, *, client="client", handler=None,
                 expected_service=SERVICE["service_ref"]):
        left, right = socket.socketpair()
        errors = []
        def worker():
            try:
                with left:
                    if handler:
                        handler(left, self.server())
                    else:
                        r.serve_connected(left, self.server(), peer_pins={self.pin("client"): "fixture-client"},
                                          resolver=authority, port=self.port, audit=self.audit, timeout=3)
            except (OSError, ValueError) as error:
                errors.append(type(error).__name__)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            with right:
                result = r.exchange_connected(right, self.client(client), hostname="periph-lab.invalid",
                                              server_pin=self.pin("server"), request=request,
                                              expected_service=expected_service, timeout=3)
            self.assertEqual(errors, [])
            return result
        finally:
            thread.join(4)
            self.assertFalse(thread.is_alive())

    def outcome(self, request, authority, expected):
        result = self.exchange(request, authority)
        self.assertEqual(result["outcome"], expected)
        self.assertEqual(result["source_kind"], "synthetic_lab")
        for field in ("physical_observation", "lineage_verified", "grants_authority", "actuation_enabled"):
            self.assertIs(result[field], False)
        self.assertIs(result["status_observed"], expected == "observed")
        if expected != "observed":
            self.assertIsNone(result["status"])
        return result

class ReadOnlyBoundary(OwnerFixture, unittest.TestCase):
    def test_real_tls_owner_status_after_audit_admission(self):
        request, authority = self.status_inputs()
        original = self.port.read
        def check_audit(intent, deadline):
            self.assertEqual(self.audit.records[-1]["outcome"], "admitted_read")
            self.assertEqual(len(self.calls), 0)
            return original(intent, deadline)
        self.port.read = check_audit
        result = self.outcome(request, authority, "observed")
        status = result["status"]
        self.assertEqual(status["publisher"]["lifecycle"], "running")
        self.assertEqual(status["publisher"]["service_ref"], SERVICE["service_ref"])
        self.assertEqual(status["device"]["presence"], "present")
        self.assertNotIn("streams", status)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.raw_requests, [r.owner_request(request["intent"])])
        self.assertEqual(cli.validate_reply(status, self.raw_requests[0]), status)
        self.assertEqual([x["phase"] for x in self.audit.records], ["decision", "result", "release"])
        self.assertEqual(self.audit.records[-1]["outcome"], "release_allowed")
        self.assertNotIn(request["session_handle"], json.dumps(self.audit.records))
        self.assertNotIn("status_revision", json.dumps(self.audit.records))
        self.assertEqual(len(self.broker.history), 0)

    def test_quarantine_and_manager_unknown_are_preserved_not_live(self):
        request, authority = self.status_inputs(recovery_ready=False)
        self.broker.uncertain.add(("fixture-robot", "fixture-periph"))
        status = self.outcome(request, authority, "observed")["status"]
        self.assertEqual(status["error_code"], "reconciliation_required")
        self.assertIn(("fixture-robot", "fixture-periph"), self.broker.uncertain)
        request, authority = self.status_inputs()
        self.manager_available = False
        status = self.outcome(request, authority, "observed")["status"]
        self.assertEqual(status["publisher"]["lifecycle"], "unknown")
        self.assertFalse(status["publisher"]["manager_available"])
        self.assertIsNone(status["publisher"]["enabled_on_boot"])

    def test_revocation_unknown_handle_and_stale_policy_never_read_owner(self):
        for change in ({"session_active": False}, {"current_policy_revision": 8},
                       {"resource_capabilities": frozenset(("acquisition.start",))}):
            request, authority = self.status_inputs(**change)
            self.outcome(request, authority, "denied")
        request, authority = self.status_inputs()
        request["session_handle"] = "0" * 64
        self.outcome(request, authority, "denied")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.raw_requests, [])

    def test_unavailable_resolver_and_unapproved_tls_peer_never_read(self):
        request, authority = self.status_inputs()
        authority.unavailable = True
        self.outcome(request, authority, "authority_unavailable")
        request, authority = self.status_inputs()
        with self.assertRaises((OSError, t.ReviewError)):
            self.exchange(request, authority, client="unapproved")
        self.assertEqual(authority.calls, 0)
        self.assertEqual(self.calls, [])

    def test_handle_replay_cannot_read_twice(self):
        request, authority = self.status_inputs()
        self.outcome(request, authority, "observed")
        self.outcome(request, authority, "denied")
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(self.raw_requests), 1)

    def test_even_resolved_scope_must_match_independent_local_registration(self):
        for scope in ({"host_id": "other-host", "robot_id": "fixture-robot", "peripheral_id": "fixture-periph"},
                      {"host_id": "fixture-host", "robot_id": "other-robot", "peripheral_id": "fixture-periph"},
                      {"host_id": "fixture-host", "robot_id": "fixture-robot", "peripheral_id": "other-periph"}):
            request, authority = self.status_inputs()
            request["intent"]["scope"] = deepcopy(scope)
            resolved = authority.resolved
            policy = deepcopy(resolved.context.verified_policy)
            policy["grants"][0]["scope"] = deepcopy(scope)
            from authorization_candidate.evaluate import Scope
            authority.resolved = replace(resolved, intent=deepcopy(request["intent"]),
                                         context=replace(resolved.context, scope=Scope(**scope), verified_policy=policy))
            self.outcome(request, authority, "status_unavailable")
        self.assertEqual(self.raw_requests, [])
        self.assertEqual(self.calls, [])

    def test_required_audit_before_read_and_after_read(self):
        for limit in (0, 1):
            with self.subTest(limit=limit):
                self.audit = Audit(limit=limit)
                request, authority = self.status_inputs()
                self.outcome(request, authority, "audit_unavailable")
                self.assertEqual(len(self.calls), limit)
        self.assertEqual(len(self.raw_requests), 1)

    def test_missing_audit_never_reads(self):
        self.audit = None
        request, authority = self.status_inputs()
        self.outcome(request, authority, "audit_unavailable")
        self.assertEqual(self.calls, [])

    def test_status_source_error_does_not_invent_stopped_or_healthy(self):
        request, authority = self.status_inputs()
        def fail(*args):
            raise OSError("private diagnostic")
        self.port.read = fail
        result = self.outcome(request, authority, "status_unavailable")
        self.assertNotIn("private diagnostic", json.dumps(result))
        self.assertEqual(self.audit.records[-1]["outcome"], "status_unavailable")

    def test_expiry_after_probe_withholds_status(self):
        request, authority = self.status_inputs()
        original = self.port.read
        # Deterministic expiry at release without real waiting.
        def expire(intent, deadline):
            value = original(intent, deadline)
            self.expired = True
            return value
        self.expired = False
        self.port.read = expire
        current = r.still_current
        def check(intent, context, resolved_at, deadline):
            return not self.expired and current(intent, context, resolved_at, deadline)
        with patch.object(r, "still_current", side_effect=check):
            self.outcome(request, authority, "authority_unavailable")
        self.assertEqual(len(self.calls), 1)

    def test_local_port_refuses_lifecycle_before_owner_and_no_raw_forward(self):
        request, authority = self.status_inputs()
        for action in ("acquisition.start", "acquisition.stop", "motor.enable"):
            with self.assertRaisesRegex(t.ReviewError, "status_only"):
                self.port.read(dict(request["intent"], capability=action), time.monotonic()+2)
        self.assertEqual(self.raw_requests, [])

    def test_legacy_and_lifecycle_frames_rejected_before_resolver_or_read(self):
        for variant in ("legacy", "review", "start", "stop", "forged"):
            request, authority = self.status_inputs()
            if variant == "legacy":
                request = r.owner_request(request["intent"])
            elif variant == "review":
                request["schema_version"] = "openrgd.periph.review-request.v0.1-candidate"
            elif variant in ("start", "stop"):
                request["intent"].update(capability="acquisition." + variant, expected_status_revision=42)
            else:
                request["context"] = {"verified": True}
            left, right = socket.socketpair()
            errors = []
            def worker():
                try:
                    with left:
                        r.serve_connected(left, self.server(), peer_pins={self.pin("client"): "fixture-client"},
                                          resolver=authority, port=self.port, audit=self.audit, timeout=3)
                except (OSError, ValueError) as error:
                    errors.append(type(error).__name__)
            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            try:
                with right:
                    with t.handshake(right, self.client(), server_side=False,
                                     hostname="periph-lab.invalid", deadline=time.monotonic()+3) as stream:
                        try:
                            t.send_frame(stream, request, time.monotonic()+3)
                            stream.settimeout(3)
                            self.assertEqual(stream.recv(2048), b"")
                        except (OSError, ssl.SSLError):
                            pass
            finally:
                thread.join(4)
                self.assertFalse(thread.is_alive())
            self.assertTrue(errors)
            self.assertEqual(authority.calls, 0)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.audit.records, [])

    def test_owner_reply_must_match_scope_service_revision_and_schema(self):
        original = self.broker.process
        for variant in ("scope", "service", "revision", "date", "disposition", "binding", "authority"):
            request, authority = self.status_inputs()
            def malformed(req, **kwargs):
                status = original(req, **kwargs)
                if variant == "scope":
                    status["robot_id"] = "other"
                elif variant == "service":
                    status["publisher"]["service_ref"] = "openrgd-other.service"
                elif variant == "revision":
                    status["status_revision"] = 1 << 53
                elif variant == "date":
                    status["observed_at"] = "not-a-time"
                elif variant == "disposition":
                    status["disposition"] = "accepted"
                elif variant == "binding":
                    status["device"]["presence"] = "absent"
                else:
                    status["actuation_enabled"] = True
                return status
            self.broker.process = malformed
            self.audit = Audit()
            self.outcome(request, authority, "status_unavailable")

    def test_client_independently_rejects_unexpected_service(self):
        request, authority = self.status_inputs()
        with self.assertRaisesRegex(t.ReviewError, "invalid_owner_status"):
            self.exchange(request, authority, expected_service="openrgd-other.service")

    def test_schema_and_response_discriminants(self):
        request, authority = self.status_inputs()
        original = deepcopy(t.validator("request").schema)
        candidate = r.validator("request").schema
        self.assertEqual(original["properties"]["intent"], candidate["properties"]["intent"])
        reply = self.outcome(request, authority, "observed")
        for changes in ({"status_observed": False}, {"physical_observation": True},
                        {"lineage_verified": True}, {"outcome": "denied"},
                        {"status": None}, {"source_kind": "physical"}):
            with self.assertRaises(t.ReviewError):
                r.check("response", dict(reply, **changes))


if __name__ == "__main__":
    unittest.main()
