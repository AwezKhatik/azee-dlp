"""Managed transfer integration over a real loopback socket and filesystem."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import httpx
import pytest
import uvicorn

from test_edm_datasets import CSV, policy, register
from test_platform import system


def test_edm_managed_paths_over_http(system, tmp_path, monkeypatch):
    app, setup, admin = system
    project = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(project / "agent" / "src"))
    from azee_agent.core import Agent, AgentError, enroll

    dataset = register(setup, admin).json()
    dataset_id = dataset["id"]
    saved = setup.post("/api/policies", headers=admin, json=policy(dataset_id))
    assert saved.status_code == 201
    policy_id = saved.json()["id"]
    enrollment = setup.post("/api/endpoints/enrollment", headers=admin, json={}).json()["token"]
    refresh = setup.put(f"/api/edm-datasets/{dataset_id}/refresh", headers=admin, json={"enabled": True})
    assert refresh.status_code == 200
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server_url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", access_log=False, lifespan="off"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    root = tmp_path / "approved"
    root.mkdir()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.025)
        assert server.started
        config = tmp_path / "endpoint" / "agent.json"
        endpoint_id = enroll(config, server_url, enrollment, [str(root)], name="Synthetic EDM transport test")
        agent = Agent(config)
        with httpx.Client(base_url=server_url, headers=admin, timeout=15, trust_env=False) as client:
            agent.heartbeat()
            synced = agent.api.call("/agent/policies")
            assert agent.config["policy_version"] == synced["version"]
            linked = next(item for item in synced["policies"] if item["id"] == policy_id)
            assert linked["edm_dataset_versions"] == {dataset_id: 1}

            def transfers(label, sample, blocked, version):
                source = root / f"{label}.txt"
                source.write_bytes(sample.encode())
                destination = tmp_path / f"{label}-destination.txt"
                copy = agent.controlled_copy(source, destination)
                assert copy["copied"] is not blocked
                assert destination.exists() is not blocked
                upload = client.post("/api/gateway/upload", data={"retain": "true"},
                                     files={"file": (source.name, source.read_bytes(), "text/plain")})
                assert upload.status_code == (403 if blocked else 200)
                result = upload.json()
                assert result["retained"] is not blocked and result["forwarded"] is False
                if not blocked:
                    assert destination.read_bytes() == source.read_bytes()
                    assert client.get("/api/uploads/" + result["object_id"]).content == source.read_bytes()
                    return source
                assert "object_id" not in result
                assert copy["decision"]["policy_id"] == policy_id
                incidents = client.get("/api/incidents").json()["items"]
                relevant = [item for item in incidents if item["file_name"] == source.name]
                assert {item["channel"] for item in relevant} == {"managed_transfer", "upload_gateway"}
                for item in relevant:
                    detail = client.get("/api/incidents/" + item["id"]).json()
                    evidence = detail["events"][-1]["edm_enforcement"]
                    assert evidence["policy_id"] == policy_id
                    assert evidence["datasets"] == [{"dataset_id": dataset_id, "dataset_version": version}]
                    assert evidence["enforcement"] == "blocked"
                    assert evidence["decision_source"] == "transfer_decision"
                    assert evidence["attribution"] == ("agent_reported" if item["channel"] == "managed_transfer" else "gateway_observed")
                    values = sample.rsplit(" ", 1)
                    assert all(value not in json.dumps(detail) for value in values)
                    for entry in detail["evidence"]:
                        payload = client.get("/api/evidence/" + entry["id"])
                        assert payload.status_code == 200
                        assert all(value not in payload.text for value in values)
                return source

            transfers("protected", "Alice Morgan 00123456789", True, 1)
            source = transfers("benign", "Ordinary public content", False, 1)
            transfers("cross-record", "Bob Taylor 00123456789", False, 1)
            new_sample = "Carol Reed 00111111111"
            transfers("before-refresh", new_sample, False, 1)
            snapshot = tmp_path / "scheduled.csv"
            snapshot.write_bytes(CSV + b"Carol Reed,00111111111\n")
            subprocess.run(
                [sys.executable, str(project / "scripts" / "push_edm_refresh.py"), server_url, dataset_id, str(snapshot)],
                env=os.environ | {"AZEE_EDM_REFRESH_TOKEN": refresh.json()["token"]},
                capture_output=True, timeout=30, check=True,
            )
            health = client.get(f"/api/endpoints/{endpoint_id}/health").json()
            assert next(check for check in health["checks"] if check["id"] == "policy_sync")["status"] == "outdated"
            assert agent.heartbeat()["policy_sync_status"] == "current"
            state = agent.api.call("/agent/policies")
            assert state["version"] > synced["version"]
            assert next(item for item in state["policies"] if item["id"] == policy_id)["edm_dataset_versions"] == {dataset_id: 2}
            endpoint = next(item for item in client.get("/api/endpoints").json()["items"] if item["id"] == endpoint_id)
            assert endpoint["policy_version"] == state["version"]
            health = client.get(f"/api/endpoints/{endpoint_id}/health").json()
            assert next(check for check in health["checks"] if check["id"] == "policy_sync")["status"] == "current"
            transfers("after-refresh", new_sample, True, 2)
            packaged_agent = os.environ.get("AZEE_TEST_PACKAGED_AGENT")
            if packaged_agent:
                app.state.settings.windows_agent_path = packaged_agent
                bundle_token = client.post("/api/endpoints/enrollment", json={}).json()["token"]
                bundle = client.post("/api/endpoints/installer", json={
                    "token": bundle_token, "server_url": server_url, "name": "Synthetic package verification",
                    "target": "local", "include_ocr": False,
                })
                assert bundle.status_code == 200
                connector = tmp_path / "Azee-DLP-Connect.exe"
                connector.write_bytes(bundle.content)
                checked = subprocess.run([str(connector), "--bundle-check"], capture_output=True, text=True, timeout=45)
                assert checked.returncode == 0, checked.stderr
                assert json.loads(checked.stdout)["server_url"] == server_url
                assert bundle_token not in checked.stdout
                command = [str(connector), "--config", str(config)]
                heartbeat = subprocess.run(command + ["heartbeat"], capture_output=True, text=True, timeout=45)
                assert heartbeat.returncode == 0, heartbeat.stderr
                assert json.loads(heartbeat.stdout)["policy_sync_status"] == "current"
                for filename, blocked in [("after-refresh.txt", True), ("benign.txt", False)]:
                    destination = tmp_path / ("packaged-" + filename)
                    copy = subprocess.run(command + ["controlled-copy", str(root / filename), str(destination)],
                                          capture_output=True, text=True, timeout=45)
                    assert copy.returncode == (2 if blocked else 0), copy.stderr
                    assert destination.exists() is not blocked
                    if not blocked:
                        assert destination.read_bytes() == (root / filename).read_bytes()
                connector.unlink()
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
    assert not thread.is_alive()
    destination = tmp_path / "disconnected-destination.txt"
    with pytest.raises(AgentError, match="transfer denied"):
        agent.controlled_copy(source, destination)
    assert not destination.exists()
    assert list(agent.spool.glob("*.enc"))
