"""Real local OCR smoke checks with an isolated database and synthetic files."""
import json
import os
from pathlib import Path
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "backend"))
sys.path.insert(0, str(PROJECT / "agent" / "src"))
for key, value in json.loads((PROJECT / ".local" / "ocr.json").read_text()).items():
    os.environ[key] = value

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from azee.config import Settings
from azee.main import create_app
from azee_agent.core import Agent, AgentError, write_private

fixtures = PROJECT.parents[1] / "investigations" / "paddleocr" / "dlp-evaluation" / "fixtures"
checks = {}
with tempfile.TemporaryDirectory(prefix="azee-ocr-verify-") as directory:
    root = Path(directory)
    app = create_app(Settings(database_url="sqlite:///" + str(root / "test.db"), state_dir=str(root / "state"),
        secret_key="synthetic-ocr-verification-" * 3, admin_password="synthetic-test-password-only", frontend_dir=str(root / "absent")))
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json={"username": "admin", "password": "synthetic-test-password-only"})
        assert login.status_code == 200
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        def upload(name, content):
            return client.post("/api/gateway/upload", headers=headers, files={"file": (name, content, "image/png")})
        sensitive = (fixtures / "card_rotated.png").read_bytes()
        result = upload("synthetic-card.png", sensitive)
        assert result.status_code == 403, result.text
        checks["rotated_card_gateway_blocked"] = True
        result = upload("synthetic-invalid-card.png", (fixtures / "invalid_card_negative.png").read_bytes())
        assert result.status_code == 200, result.text
        checks["invalid_luhn_gateway_allowed"] = True
        unreadable = upload("unreadable.png", b"not an image")
        assert unreadable.status_code == 403 and unreadable.json()["scan_status"] == "failed"
        checks["unreadable_image_gateway_denied"] = True

        token = client.post("/api/endpoints/enrollment", headers=headers, json={}).json()["token"]
        enrolled = client.post("/api/agent/enroll", json={"token": token, "name": "Synthetic OCR verification", "platform": "Windows", "username": "synthetic", "agent_version": "0.1.0", "capabilities": ["discovery", "controlled_copy", "image_ocr"]})
        assert enrolled.status_code == 200, enrolled.text
        device = enrolled.json()
        monitored = root / "authorized"
        monitored.mkdir()
        source = monitored / "synthetic-card.png"
        source.write_bytes(sensitive)
        config = root / "agent-state" / "config.json"
        write_private(config, json.dumps({"server": "http://127.0.0.1:8765/api", "token": device["token"],
            "endpoint_id": device["endpoint_id"], "roots": [str(monitored)], "max_file_bytes": 16 * 1024 * 1024,
            "policy_version": 0, "spool_key": Fernet.generate_key().decode()}).encode())
        agent = Agent(config)
        class DeviceAPI:
            def call(self, path, payload=None):
                kwargs = {"headers": {"Authorization": "Bearer " + device["token"]}}
                response = client.post("/api" + path, json=payload, **kwargs) if payload is not None else client.get("/api" + path, **kwargs)
                if response.status_code >= 400:
                    raise AgentError("Synthetic verification API rejected request")
                return response.json()
        agent.api = DeviceAPI()
        _, event = agent.event(source, "discovery", "scan")
        agent.submit(event)
        inventory = client.get("/api/discovery", headers=headers).json()["items"]
        assert inventory and inventory[0]["classifications"]
        assert inventory[0]["extraction"]["method"] == "ocr"
        checks["agent_discovery_ocr_classification"] = True
        destination = monitored / "denied-copy.png"
        result = agent.controlled_copy(source, destination)
        assert result["copied"] is False and not destination.exists()
        checks["agent_sensitive_copy_denied"] = True
        bad = monitored / "unreadable.png"
        bad.write_bytes(b"not an image")
        result = agent.controlled_copy(bad, monitored / "bad-copy.png")
        assert result["copied"] is False and result["decision"]["inspection_complete"] is False
        checks["agent_unreadable_copy_denied"] = True
    app.state.engine.dispose()

output = PROJECT.parents[1] / "investigations" / "paddleocr" / "dlp-evaluation" / "integration-smoke.json"
output.write_text(json.dumps({"synthetic_only": True, "checks": checks}, indent=2) + "\n", encoding="utf-8")
print(json.dumps(checks, indent=2))
