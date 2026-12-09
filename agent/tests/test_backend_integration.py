"""Real HTTP agent/backend contract tests, isolated from deployment and user files."""
import asyncio
import json
import os
import subprocess
import runpy
from types import SimpleNamespace
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "agent" / "src"))
sys.path.insert(0, str(PROJECT / "backend"))

from azee_agent.core import API, Agent, AgentError, enroll, iter_files


class BackendIntegrationTests(unittest.TestCase):
    def setUp(self):
        import uvicorn
        from azee.config import Settings
        from azee.main import create_app
        self.temporary = tempfile.TemporaryDirectory(prefix="azee-integration-")
        self.base = Path(self.temporary.name)
        self.root = self.base / "authorized-fixtures"
        self.root.mkdir()
        self.app = create_app(Settings(
            _env_file=None,
            environment="development",
            database_url="sqlite:///" + str(self.base / "integration.db"),
            state_dir=str(self.base / "server-state"),
            secret_key="synthetic-integration-test-key-" + "x" * 48,
            admin_username="integration-admin",
            admin_password="SyntheticIntegrationPassword!42",
            oidc_issuer="", oidc_audience="", oidc_jwks_url="",
            frontend_dir=str(self.base / "nonexistent-frontend"),
        ))
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.listen(128)
        self.server = uvicorn.Server(uvicorn.Config(self.app, log_level="error", access_log=False))
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.socket]}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        deadline = time.monotonic() + 15
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(self.server.started, "Isolated backend failed to start")
        self.url = "http://127.0.0.1:" + str(self.socket.getsockname()[1])
        self.admin = API(self.url)
        login = self.admin.call("/auth/login", {"username": "integration-admin", "password": "SyntheticIntegrationPassword!42"})
        self.admin.token = login["access_token"]
        token = self.admin.call("/endpoints/enrollment", {"name": "Generated integration endpoint"})["token"]
        self.config = self.base / "agent-private" / "agent.json"
        self.endpoint_id = enroll(self.config, self.url, token, [str(self.root)], "Generated integration endpoint")
        self.agent = Agent(self.config)

    def stop_server(self):
        self.server.should_exit = True
        self.thread.join(timeout=10)
        self.socket.close()
        self.app.state.engine.dispose()
        self.temporary.cleanup()
        if self.thread.is_alive():
            raise AssertionError("Integration server did not shut down cleanly")

    def make_block_policy(self):
        return self.admin.call("/policies", {
            "name": "Synthetic integration transfer guard", "enabled": True,
            "priority": 0, "mode": "enforce", "action": "block", "severity": "high",
            "conditions": {"channels": ["managed_transfer"]},
            "keywords": ["AZEE_SYNTHETIC_PROTECTED"],
        })

    def test_real_enrollment_sync_discovery_allow_block_and_revoke(self):
        self.make_block_policy()
        self.assertEqual(self.agent.heartbeat()["policy_sync_status"], "current")
        endpoints = self.admin.call("/endpoints")["items"]
        endpoint = next(item for item in endpoints if item["id"] == self.endpoint_id)
        self.assertEqual(endpoint["policy_version"], self.agent.config["policy_version"])
        self.assertIn("controlled_copy", endpoint["capabilities"])

        benign = self.root / "benign.txt"
        sensitive = self.root / "sensitive.txt"
        benign.write_text("An ordinary generated test document.", encoding="utf-8")
        sensitive.write_text("AZEE_SYNTHETIC_PROTECTED\nSynthetic card: 4111 1111 1111 1111", encoding="utf-8")
        for path in iter_files([str(self.root)]):
            result = self.agent.observe(path, channel="discovery", operation="scan")
            self.assertFalse(result.get("queued", False))
        discovery = self.admin.call("/discovery")["items"]
        self.assertTrue(any(item["path"] == str(sensitive) for item in discovery))

        allowed = self.base / "allowed.txt"
        denied = self.base / "denied.txt"
        self.assertTrue(self.agent.controlled_copy(benign, allowed)["copied"])
        self.assertEqual(allowed.read_bytes(), benign.read_bytes())
        decision = self.agent.controlled_copy(sensitive, denied)
        self.assertFalse(decision["copied"])
        self.assertEqual(decision["decision"]["action"], "block")
        self.assertFalse(denied.exists())
        incidents = self.admin.call("/incidents")["items"]
        blocked = next(item for item in incidents if item["channel"] == "managed_transfer" and item["file_name"] == sensitive.name)
        detail = self.admin.call("/incidents/" + blocked["id"])
        self.assertTrue(detail["evidence"])
        self.assertIn("blocked", json.dumps(detail))

        self.admin.call("/endpoints/" + self.endpoint_id + "/revoke", {})
        with self.assertRaises(AgentError):
            self.agent.heartbeat()
        revoked_destination = self.base / "revoked.txt"
        with self.assertRaises(AgentError):
            self.agent.controlled_copy(benign, revoked_destination)
        self.assertFalse(revoked_destination.exists())
        self.assertTrue(list(self.agent.spool.glob("*.enc")))

    def test_fleet_probe_measures_steady_and_cold_cycles_on_real_http(self):
        version = self.agent.heartbeat()["cached_policy_version"]
        measure = runpy.run_path(str(PROJECT / "scripts/benchmark_endpoint_sync.py"))["measure"]
        for cold, expected_requests in [(False, 3), (True, 6)]:
            args = SimpleNamespace(origin=self.url, concurrency=1, rounds=3,
                                   rate=10, policy_version=version, cold=cold)
            report = asyncio.run(measure(args, [self.agent.config["token"]]))
            self.assertEqual(report["counts"]["current"], 3)
            self.assertEqual(report["counts"]["http_attempted"], expected_requests)
            self.assertNotIn("failed", report["counts"])
            self.assertNotIn(self.agent.config["token"], json.dumps(report))

    def test_mixed_probe_and_rollout_refresh_over_real_http(self):
        benchmark = runpy.run_path(str(PROJECT / "scripts/benchmark_endpoint_sync.py"))
        version = self.agent.heartbeat()['cached_policy_version']
        args = SimpleNamespace(origin=self.url, concurrency=1, rounds=2,
                               rate=10, policy_version=version + 100, cold=False,
                               mixed_every=1, refresh_stale=True)
        report = asyncio.run(benchmark['measure'](args, [self.agent.config['token']]))
        self.assertEqual(report['counts']['mixed_cycles'], 2)
        self.assertEqual(report['counts']['rollout_converged'], 1)
        self.assertTrue(benchmark['acceptance'](report, 10000)['passed'])
        self.assertNotIn(self.agent.config['token'], json.dumps(report))

    def test_real_event_replay_after_lost_ack_is_idempotent(self):
        path = self.root / "replay.txt"
        path.write_text("Synthetic card: 4111 1111 1111 1111", encoding="utf-8")
        _, event = self.agent.event(path, "discovery", "scan")
        real_call = self.agent.api.call
        responses = []
        def lose_ack(route, payload=None):
            response = real_call(route, payload)
            responses.append(response)
            raise AgentError("Synthetic connection loss after server commit")
        with patch.object(self.agent.api, "call", side_effect=lose_ack):
            self.assertTrue(self.agent.submit(event)["queued"])
        self.assertEqual(self.agent.flush(), 1)
        replay = self.agent.api.call("/agent/events", event)
        self.assertTrue(replay["duplicate"])
        self.assertEqual(replay["event_id"], responses[0]["event_id"])
        detail = self.admin.call("/incidents/" + replay["incident_id"])
        self.assertEqual(detail["event_count"], 1)
        self.assertEqual(len(detail["events"]), 1)
        self.assertFalse(list(self.agent.spool.glob("*.enc")))

    def test_packaged_mail_filter_over_real_http(self):
        from email.message import EmailMessage
        executable = os.environ.get('AZEE_TEST_CHANNEL_PACKAGE')
        if not executable:
            self.skipTest('Set AZEE_TEST_CHANNEL_PACKAGE to the built candidate')
        for body, allowed in [('Ordinary synthetic message', True), ('4111 1111 1111 1111', False)]:
            message = EmailMessage()
            message.set_content(body)
            raw = message.as_bytes()
            result = subprocess.run([executable, 'mail-filter', '--config', str(self.config),
                                     '--recipient', 'synthetic@example.test', '--authorize-content-upload'],
                                    input=raw, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 0 if allowed else 69, result.stderr.decode(errors='replace'))
            self.assertEqual(result.stdout, raw if allowed else b'')
        self.admin.call('/endpoints/' + self.endpoint_id + '/revoke', {})
        result = subprocess.run([executable, 'mail-filter', '--config', str(self.config),
                                 '--recipient', 'synthetic@example.test', '--authorize-content-upload'],
                                input=raw, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 75)
        self.assertEqual(result.stdout, b'')

    def test_real_single_use_enrollment_rejects_token_reuse(self):
        token = self.admin.call("/endpoints/enrollment", {})["token"]
        enroll(self.base / "second-private" / "agent.json", self.url, token, [str(self.root)])
        with self.assertRaises(AgentError):
            enroll(self.base / "third-private" / "agent.json", self.url, token, [str(self.root)])
        self.assertFalse((self.base / "third-private" / "agent.json").exists())


if __name__ == "__main__":
    unittest.main()
