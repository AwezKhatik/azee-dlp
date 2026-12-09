"""Missing endpoint OCR is an explicit failure, never a clean observation."""
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from azee_agent.core import Agent, AgentExtractionError, capabilities, extract, local_ocr_status
from azee_agent.windows_launcher import endpoint_ocr_message
from azee_ocr import OCRError


def image_agent(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    source = root / "synthetic.png"
    source.write_bytes(b"\x89PNG\r\n\x1a\nsynthetic image handled by adapter fixture")
    agent = Agent.__new__(Agent)
    agent.path = tmp_path / "private" / "agent.json"
    agent.config = {"roots": [str(root)]}
    return agent, source


@pytest.mark.parametrize("state,code", [
    ({"enabled": False, "configured": True}, "ocr_disabled"),
    ({"enabled": True, "configured": False}, "ocr_runtime_unavailable"),
])
def test_unavailable_endpoint_ocr_reports_specific_failure_and_keeps_text_working(tmp_path, state, code):
    agent, source = image_agent(tmp_path)
    with patch("azee_ocr.availability", return_value=state), patch("azee_ocr.extract_document", side_effect=OCRError("Local OCR is disabled or unavailable")):
        _, event = agent.event(source, "discovery", "scan")
        assert event["text"] == ""
        assert event["extraction"]["inspection_status"] == "failed"
        assert event["extraction"]["failures"] == [{"code": code, "source": {}}]
        assert "local_document_ocr" not in capabilities()
        assert extract(b"EMP-123456", "synthetic.txt") == "EMP-123456"


def test_missing_ocr_client_is_distinguished_without_importing_or_disclosing_paths(tmp_path):
    agent, source = image_agent(tmp_path)
    with patch.dict(sys.modules, {"azee_ocr": None}):
        assert local_ocr_status()["status"] == "client_unavailable"
        _, event = agent.event(source, "file_watch", "created")
        assert event["extraction"]["failures"][0]["code"] == "ocr_client_unavailable"
        assert "missing the OCR client" in endpoint_ocr_message()


def test_runtime_paths_race_maps_to_runtime_unavailable(tmp_path):
    agent, source = image_agent(tmp_path)
    with patch("azee_ocr.extract_document", side_effect=OCRError("Local OCR runtime configuration is invalid")):
        _, event = agent.event(source, "file_watch", "modified")
        assert event["extraction"]["failures"][0]["code"] == "ocr_runtime_unavailable"


def test_unrecognized_runtime_error_never_leaks_content_into_event_or_error(tmp_path):
    agent, source = image_agent(tmp_path)
    private_text = "synthetic-private-value C:/sensitive/config secret-token"
    with patch("azee_ocr.extract_document", side_effect=OCRError(private_text)):
        _, event = agent.event(source, "discovery", "scan")
        assert event["extraction"]["failures"][0]["code"] == "extraction_failed"
        assert private_text not in json.dumps(event)
        with pytest.raises(AgentExtractionError) as failure:
            extract(source.read_bytes(), source.name)
        assert private_text not in str(failure.value)


def test_bad_ocr_availability_is_sanitized_and_never_claims_readiness():
    with patch("azee_ocr.availability", side_effect=RuntimeError("synthetic-private-path")):
        assert local_ocr_status()["status"] == "unavailable"
        message = endpoint_ocr_message()
        assert "synthetic-private-path" not in message
        assert "agent + OCR download" in message
    with patch("azee_ocr.availability", return_value={"enabled": True, "configured": True}):
        assert "local_document_ocr" in capabilities()
        assert "Model readiness is checked when inspecting" in endpoint_ocr_message()
    with patch("azee_ocr.availability", return_value={"enabled": False, "configured": True}):
        assert "disabled" in endpoint_ocr_message()
        assert "Text-file monitoring can still run" in endpoint_ocr_message()


def test_successful_ocr_still_flows_to_existing_event_text_and_metadata(tmp_path):
    agent, source = image_agent(tmp_path)
    report = {"text": "202-555-0147", "engine": "PaddleOCR", "inspection_status": "inspected"}
    with patch("azee_ocr.extract_document", return_value=report):
        _, event = agent.event(source, "discovery", "scan")
    assert event["text"] == "202-555-0147"
    assert event["extraction"]["inspection_status"] == "inspected"
    assert event["extraction"]["failures"] == []
