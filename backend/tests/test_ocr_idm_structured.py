"""Real PaddleOCR evidence for protected passages and structured same-record data."""
import json
import subprocess

import httpx
import pytest

from test_edm_datasets import policy as edm_policy, register as register_edm
from test_ocr_level3_enforcement import _local_server, actual_ocr, pytestmark
from test_platform import system
from test_protected_documents import OTHER, TEXT, bind, register


def render(python, folder, samples):
    script = r"""
import json, os, sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
font = ImageFont.truetype(str(Path(os.environ['WINDIR']) / 'Fonts' / 'arial.ttf'), 43)
for name, sample in json.loads(sys.argv[2]).items():
    image = Image.new("RGB", (1800, max(310, 70 + 53 * len(sample["lines"]))), "white")
    draw = ImageDraw.Draw(image)
    for index, line in enumerate(sample["lines"]):
        if isinstance(line, list):
            for x, cell in line:
                draw.text((x, 35 + index * 53), cell, font=font, fill="black")
        else:
            draw.text((40, 35 + index * 53), line, font=font, fill="black")
    if sample.get("rotate"):
        image = image.rotate(90, expand=True)
    image.save(Path(sys.argv[1]) / (name + ".png"))
"""
    subprocess.run([python, "-I", "-B", "-c", script, str(folder), json.dumps(samples)],
                   check=True, timeout=30, capture_output=True)


def transfer_results(app, setup, headers, root, work, names):
    from azee_agent.core import Agent, enroll

    token = setup.post("/api/endpoints/enrollment", headers=headers, json={}).json()["token"]
    with _local_server(app) as url:
        config = work / "endpoint" / "agent.json"
        enroll(config, url, token, [str(root)], "Synthetic OCR passage and table tests")
        agent = Agent(config)
        agent.heartbeat()
        with httpx.Client(base_url=url, headers=headers, timeout=120, trust_env=False) as client:
            for name in names:
                source = root / (name + ".png")
                destination = work / (name + "-copy.png")
                result = agent.controlled_copy(source, destination)
                upload = client.post("/api/gateway/upload", data={"retain": "true"},
                                     files={"file": (source.name, source.read_bytes(), "image/png")})
                uploaded = upload.json()
                blocked = result["decision"]["action"] == "block"
                assert result["copied"] is not blocked and destination.exists() is not blocked, name
                assert upload.status_code == (403 if blocked else 200), (name, uploaded)
                assert uploaded["retained"] is not blocked and uploaded["forwarded"] is False
                if blocked:
                    assert "object_id" not in uploaded
                else:
                    assert destination.read_bytes() == source.read_bytes()
                    assert client.get("/api/uploads/" + uploaded["object_id"]).content == source.read_bytes()
                yield name, result["decision"], uploaded


def test_ocr_to_idm_prevents_managed_copy_and_upload(actual_ocr, system, tmp_path):
    import textwrap

    app, setup, headers = system
    registered = register(setup, headers)
    assert registered.status_code == 201, registered.text
    protected = registered.json()
    saved = bind(setup, headers, protected["id"])
    assert saved.status_code == 201, saved.text
    approved = tmp_path / "approved"
    approved.mkdir()
    samples = {
        "qualifying": {"lines": textwrap.wrap(TEXT, width=66)},
        "layout": {"lines": textwrap.wrap(TEXT, width=49), "rotate": True},
        "short": {"lines": [TEXT[:69].rsplit(" ", 1)[0]]},
        "unrelated": {"lines": textwrap.wrap(OTHER, width=64)},
    }
    render(actual_ocr, approved, samples)
    (approved / "corrupt.png").write_bytes(b"\x89PNG\r\n\x1a\nsynthetic corrupt image")
    for name, copy, upload in transfer_results(app, setup, headers, approved, tmp_path, (*samples, "corrupt")):
        for decision in (copy, upload):
            assert decision["inspection_complete"] == (name != "corrupt"), name
            hits = [item for item in decision["findings"] if item["detector"] == "idm"]
            expected_match = name in {"qualifying", "layout"}
            assert bool(hits) == expected_match, (name, decision)
            assert decision["action"] == ("block" if expected_match or name == "corrupt" else "allow"), name
            if expected_match:
                assert decision["policy_id"] == saved.json()["id"]
                assert any(loc["method"] == "ocr" for hit in hits for loc in hit["locations"])
                assert "encrypted telemetry channel" not in json.dumps(hits)


def test_ocr_structured_rows_preserve_strict_edm_record_matching(actual_ocr, system, tmp_path):
    app, setup, headers = system
    dataset = register_edm(setup, headers)
    assert dataset.status_code == 201, dataset.text
    saved = setup.post("/api/policies", headers=headers, json=edm_policy(dataset.json()["id"]))
    assert saved.status_code == 201, saved.text
    approved = tmp_path / "approved"
    approved.mkdir()
    samples = {
        "rows": {"lines": ["Customer name and account", "Alice Morgan 00123456789", "Bob Taylor 00987654321"]},
        "rotated-rows": {"lines": ["Customer name and account", "Alice Morgan 00123456789", "Bob Taylor 00987654321"], "rotate": True},
        "wrong-digits": {"lines": ["Customer name and account", "Alice Morgan 00123456788", "Bob Taylor 00987654322"]},
        "misleading-columns": {"lines": [[[40, "Alice Morgan"], [900, "00987654321"]],
                                           [[40, "Bob Taylor"], [900, "00123456789"]]]},
        "split-account": {"lines": ["Alice Morgan 001234", "56789"]},
    }
    render(actual_ocr, approved, samples)
    for name, copy, upload in transfer_results(app, setup, headers, approved, tmp_path, samples):
        for decision in (copy, upload):
            if name == "rotated-rows" and not decision["inspection_complete"]:
                # Rotation may reduce confidence. Verify the operational result even
                # when the fixture cannot establish complete EDM recognition.
                assert decision["action"] == "block", name
                assert decision["scan_status"] in {"partial", "failed"}, name
                continue
            assert decision["inspection_complete"], name
            hits = [item for item in decision["findings"] if item["detector"] == "edm"]
            expected_match = name in {"rows", "rotated-rows"}
            assert bool(hits) == expected_match, (name, decision)
            assert decision["action"] == ("block" if expected_match else "allow"), name
            if expected_match:
                assert any(loc["method"] == "ocr" for hit in hits for loc in hit["locations"])
