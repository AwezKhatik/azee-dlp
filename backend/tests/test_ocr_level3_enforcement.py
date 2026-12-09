"""Opt-in real Windows OCR and managed enforcement over a loopback socket.

Set AZEE_TEST_REAL_OCR=1 and provision the documented local OCR runtime.
No monitoring, network exposure, or live service is needed.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess
import threading
import time

import httpx
import pytest
import uvicorn

from test_edm_datasets import register
from test_platform import system


pytestmark = pytest.mark.skipif(
    os.name != "nt" or os.getenv("AZEE_TEST_REAL_OCR") != "1",
    reason="requires opt-in Windows OCR runtime (AZEE_TEST_REAL_OCR=1)",
)


@contextmanager
def _local_server(app):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(uvicorn.Config(
            app, log_level="error", access_log=False, lifespan="off", timeout_graceful_shutdown=1,
        ))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(.02)
            assert server.started
            yield url
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


@pytest.fixture
def actual_ocr(monkeypatch):
    import azee_ocr

    project = Path(__file__).resolve().parents[2]
    monkeypatch.syspath_prepend(str(project / "agent" / "src"))
    config = project / ".local" / "ocr.json"
    if not os.getenv("AZEE_OCR_CONFIG") and config.is_file():
        monkeypatch.setenv("AZEE_OCR_CONFIG", str(config))
    assert azee_ocr.availability()["status"] == "configured", "Provision and enable OCR before opting in"
    try:
        yield azee_ocr._settings()["AZEE_OCR_PYTHON"]
    finally:
        azee_ocr._stop()


def _render_images(python, root, samples):
    # Generate fixtures with the existing OCR runtime's Pillow; no new dependency.
    script = """
import json, os, sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
root = Path(sys.argv[1])
font = ImageFont.truetype(str(Path(os.environ['WINDIR']) / 'Fonts' / 'arial.ttf'), 48)
for label, text in json.loads(sys.argv[2]).items():
    image = Image.new('RGB', (1700, 200), 'white')
    ImageDraw.Draw(image).text((25, 55), text, font=font, fill='black')
    image.save(root / (label + '.png'))
"""
    subprocess.run(
        [python, "-I", "-B", "-c", script, str(root), json.dumps(samples)],
        check=True, timeout=30, capture_output=True,
    )


def test_real_ocr_level3_copy_and_gateway_enforce_same_policy(actual_ocr, system, tmp_path):
    from azee_agent.core import Agent, enroll

    app, setup, headers = system
    dataset = register(setup, headers)
    assert dataset.status_code == 201
    identifier = dataset.json()["id"]
    rules = {
        "name": "Synthetic OCR Level 3 combined policy",
        "priority": 0, "mode": "enforce", "action": "block",
        "conditions": {"match": "all", "detectors": []},
        "custom_patterns": [{"name": "Synthetic reference", "pattern": r"\b987654321\b"}],
        "keywords": ["Project Zebra"], "keyword_match": "whole_term",
        "edm_rules": [{
            "dataset_id": identifier, "primary_field": "bank_account",
            "supporting_fields": ["customer_name"], "min_supporting_fields": 1, "proximity": 100,
        }],
    }
    saved = setup.post("/api/policies", headers=headers, json=rules)
    assert saved.status_code == 201, saved.text
    policy_id = saved.json()["id"]
    token = setup.post("/api/endpoints/enrollment", headers=headers, json={}).json()["token"]
    approved = tmp_path / "approved"
    approved.mkdir()
    samples = {
        "positive": "Alice Morgan 00123456789 Project Zebra 987654321",
        "cross-record": "Alice Morgan 00987654321 Project Zebra 987654321",
        "no-regex": "Alice Morgan 00123456789 Project Zebra 987654322",
        "no-dictionary": "Alice Morgan 00123456789 Project Giraffe 987654321",
    }
    _render_images(actual_ocr, approved, samples)
    (approved / "corrupt.png").write_bytes(b"\x89PNG\r\n\x1a\nnot a complete image")

    with _local_server(app) as url:
        config = tmp_path / "endpoint" / "agent.json"
        enroll(config, url, token, [str(approved)], "Synthetic OCR Level 3 endpoint")
        agent = Agent(config)
        agent.heartbeat()
        with httpx.Client(base_url=url, headers=headers, timeout=120, trust_env=False) as http:
            simulation = http.post(
                "/api/classification/test-file", data={"policy": json.dumps(rules)},
                files={"file": ("positive.png", (approved / "positive.png").read_bytes(), "image/png")},
            )
            assert simulation.status_code == 200, simulation.text
            simulated = simulation.json()
            assert simulated["simulation"] and simulated["inspection_complete"]
            assert simulated["matched"] and simulated["action"] == "block"
            summary = simulated["extraction_summary"]
            assert summary["ocr_attempted"] is True
            assert summary["engine"] == "EasyOCR" and summary["engine_version"]
            assert summary["coverage"]["images_scanned"] == 1

            for label in (*samples, "corrupt"):
                source = approved / f"{label}.png"
                destination = tmp_path / f"{label}-copy.png"
                blocked = label in {"positive", "corrupt"}
                complete = label != "corrupt"
                result = agent.controlled_copy(source, destination)
                assert result["copied"] is not blocked, label
                assert destination.exists() is not blocked, label
                assert result["decision"]["inspection_complete"] is complete, label
                if not blocked:
                    assert destination.read_bytes() == source.read_bytes()
                upload = http.post(
                    "/api/gateway/upload", data={"retain": "true"},
                    files={"file": (source.name, source.read_bytes(), "image/png")},
                )
                assert upload.status_code == (403 if blocked else 200), (label, upload.text)
                response = upload.json()
                assert response["inspection_complete"] is complete, label
                assert response["forwarded"] is False
                assert response["retained"] is not blocked
                if not blocked:
                    assert http.get("/api/uploads/" + response["object_id"]).content == source.read_bytes()
                if label == "positive":
                    for decision in (result["decision"], response):
                        assert decision["policy_id"] == policy_id
                        findings = {item["detector"]: item for item in decision["findings"]}
                        for detector in ("custom", "keyword", "edm"):
                            assert any(loc["method"] == "ocr" for loc in findings[detector]["locations"])
                        for sensitive in ("Alice Morgan", "00123456789", "987654321"):
                            assert sensitive not in json.dumps(findings)
                if label == "corrupt":
                    assert result["decision"]["action"] == response["action"] == "block"
                    assert "object_id" not in response


def test_real_scanned_pdf_gateway_retention(actual_ocr, system, tmp_path):
    app, setup, headers = system
    saved = setup.post("/api/policies", headers=headers, json={
        "name": "Synthetic PDF payment controls", "priority": 0, "mode": "enforce", "action": "block",
        "conditions": {"detectors": ["payment_card"], "channels": ["upload_gateway"]},
    })
    assert saved.status_code == 201, saved.text
    _render_images(actual_ocr, tmp_path, {
        "positive": "Synthetic card 4111 1111 1111 1111",
        "benign": "Synthetic meeting agenda",
    })
    # Pillow writes the fixture as a raster-only PDF.
    subprocess.run([
        actual_ocr, "-I", "-B", "-c",
        "import sys; from pathlib import Path; from PIL import Image; "
        "root=Path(sys.argv[1]); "
        "[Image.open(root/(n+'.png')).save(root/(n+'.pdf'), 'PDF', resolution=144) "
        "for n in ('positive','benign')]",
        str(tmp_path),
    ], check=True, timeout=30, capture_output=True)
    with _local_server(app) as url, httpx.Client(base_url=url, headers=headers, timeout=120, trust_env=False) as client:
        for label in ("positive", "benign"):
            path = tmp_path / (label + ".pdf")
            original = path.read_bytes()
            response = client.post("/api/gateway/upload", data={"retain": "true"},
                                   files={"file": (path.name, original, "application/pdf")})
            blocked = label == "positive"
            assert response.status_code == (403 if blocked else 200), response.text
            decision = response.json()
            assert decision["inspection_complete"] and decision["retained"] is not blocked
            if blocked:
                assert decision["action"] == "block" and not decision.get("object_id")
                assert decision["policy_id"] == saved.json()["id"]
                assert any(location["method"] == "ocr" and location["source"]["page"] == 1
                           for finding in decision["findings"] if finding["detector"] == "payment_card"
                           for location in finding["locations"])
            else:
                assert client.get("/api/uploads/" + decision["object_id"]).content == original
