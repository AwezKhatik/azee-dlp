from datetime import datetime, timedelta, timezone
import json
import struct
from pathlib import Path
from unittest.mock import Mock

import pytest

from azee_agent.bundle import MAGIC, MAX_PAYLOAD, bundle_summary, encode_bundle, read_bundle, validate_bundle
from azee_agent.core import AgentError

NOW = datetime(2026, 10, 18, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize(("command", "parameters", "result", "exit_code"), [
    ("controlled-copy", ["source.txt", "destination.txt", "--acknowledge-warning"], {"copied": False}, 2),
    ("heartbeat", [], {}, 0),
    ("flush", [], 0, 0),
])
def test_packaged_operational_commands_use_existing_cli(monkeypatch, tmp_path, command, parameters, result, exit_code):
    from azee_agent import cli, windows_launcher

    config = tmp_path / "alternate config.json"
    agent = Mock()
    operation = getattr(agent, command.replace("-", "_"))
    operation.return_value = result
    factory = Mock(return_value=agent)
    monkeypatch.setattr(cli, "Agent", factory)
    monkeypatch.setattr(windows_launcher, "read_bundle", lambda *args, **kwargs: pytest.fail("CLI must use existing enrollment"))
    assert windows_launcher.main(["--config", str(config), command, *parameters]) == exit_code
    factory.assert_called_once_with(config)
    if command == "controlled-copy":
        operation.assert_called_once_with(Path("source.txt"), Path("destination.txt"), True)
    else:
        operation.assert_called_once_with()


def test_packaged_cli_rejects_unknown_flags_and_unexposed_commands(monkeypatch, tmp_path):
    from azee_agent import cli, windows_launcher

    monkeypatch.setattr(cli, "Agent", lambda *args: pytest.fail("Invalid arguments must not open an enrollment"))
    monkeypatch.setattr(windows_launcher, "read_bundle", lambda *args, **kwargs: pytest.fail("Invalid arguments must not open installer"))
    assert windows_launcher.main(["--unknown", "heartbeat"]) == 1
    assert windows_launcher.main(["--config", str(tmp_path / "config.json"), "enroll"]) == 1
    with pytest.raises(SystemExit) as exit_info:
        windows_launcher.main([f"--config={tmp_path / 'config.json'}", "heartbeat", "--unknown"])
    assert exit_info.value.code == 2


def payload(**changes):
    value = {"version": 1, "token": "t" * 43, "server_url": "https://dlp.example.com", "expires_at": (NOW + timedelta(hours=1)).isoformat(), "name": "Authorized laptop"}
    return value | changes


def test_roundtrip_bounded_overlay_and_sanitized_check(tmp_path, monkeypatch, capsys):
    path = tmp_path / "agent.exe"
    current = payload(expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat())
    path.write_bytes(b"MZ-not-executed-test-fixture" + encode_bundle(current))
    assert read_bundle(path) == current
    from azee_agent import windows_launcher
    monkeypatch.setattr(windows_launcher.sys, "frozen", True, raising=False)
    monkeypatch.setattr(windows_launcher.sys, "executable", str(path))
    assert windows_launcher.main(["--bundle-check"]) == 0
    output = capsys.readouterr().out
    assert current["token"] not in output
    assert json.loads(output) == bundle_summary(current)


@pytest.mark.parametrize("changes", [
    {"version": True}, {"version": 2}, {"token": "short"}, {"token": "a" * 32 + "\n"},
    {"name": ""}, {"name": "line\nbreak"}, {"name": "x" * 181},
    {"server_url": "http://dlp.example.com"}, {"server_url": "https://user:password@example.com"},
    {"server_url": "https:///api"}, {"server_url": "https://example.com:bad"},
    {"server_url": "https://example.com?token=secret"}, {"server_url": "https://exa\nmple.com"},
    {"expires_at": "2026-10-18T13:00:00"}, {"expires_at": "2026-10-18T13:00:00+01:00"},
    {"expires_at": NOW.isoformat()}, {"expires_at": (NOW + timedelta(days=2)).isoformat()},
    {"unexpected": "value"},
])
def test_reject_invalid_untrusted_fields(changes):
    with pytest.raises(AgentError):
        validate_bundle(payload(**changes), now=NOW)


def test_local_development_and_expired_resume():
    assert validate_bundle(payload(server_url="http://127.0.0.1:8765"), now=NOW)
    expired = payload(expires_at=(NOW - timedelta(hours=1)).isoformat())
    assert validate_bundle(expired, now=NOW, allow_expired=True)
    with pytest.raises(AgentError, match="expired"):
        encode_bundle(expired, now=NOW)


def test_service_bundle_requires_digest_and_allows_local_development_without_ca():
    value = payload(version=3, service_sha256='a'*64, server_url='http://127.0.0.1:8765')
    assert validate_bundle(value, now=NOW) == value
    with pytest.raises(AgentError):
        validate_bundle(value | {'service_sha256': '../service.exe'}, now=NOW)
    with pytest.raises(AgentError):
        validate_bundle({key: item for key, item in value.items() if key != 'service_sha256'}, now=NOW)


@pytest.mark.parametrize("raw", [b"", b"MZ" + b"x" * 30, b"MZ" + struct.pack(">I", MAX_PAYLOAD + 1) + MAGIC,
                                 b"MZ" + struct.pack(">I", 200) + MAGIC, b"MZ" + struct.pack(">I", 0) + MAGIC,
                                 b"MZ\xff" + struct.pack(">I", 1) + MAGIC])
def test_missing_corrupt_oversized_bundle(tmp_path, raw):
    path = tmp_path / "agent.exe"
    path.write_bytes(raw)
    with pytest.raises(AgentError):
        read_bundle(path, now=NOW)


def test_duplicate_json_fields_rejected(tmp_path):
    raw = json.dumps(payload())[:-1].encode() + b',"token":"' + b"z" * 43 + b'"}'
    path = tmp_path / "agent.exe"
    path.write_bytes(b"MZ" + raw + struct.pack(">I", len(raw)) + MAGIC)
    with pytest.raises(AgentError):
        read_bundle(path, now=NOW)


def test_invalid_check_does_not_echo_token(tmp_path, monkeypatch, capsys):
    from azee_agent import windows_launcher
    raw = json.dumps(payload(expires_at="invalid")).encode()
    path = tmp_path / "agent.exe"
    path.write_bytes(b"MZ" + raw + struct.pack(">I", len(raw)) + MAGIC)
    monkeypatch.setattr(windows_launcher.sys, "frozen", True, raising=False)
    monkeypatch.setattr(windows_launcher.sys, "executable", str(path))
    assert windows_launcher.main(["--bundle-check"]) == 1
    assert payload()["token"] not in capsys.readouterr().err


def test_concurrent_launcher_lock_prevents_second_run_and_releases(tmp_path):
    from azee_agent.windows_launcher import launcher_lock
    config = tmp_path / "private-state" / "agent.json"
    with launcher_lock(config):
        with pytest.raises(AgentError, match="already running"):
            with launcher_lock(config):
                pytest.fail("A second launcher must not own the enrollment state")
    with launcher_lock(config):
        assert not config.exists()


def test_existing_enrollment_for_other_server_stops_before_gui(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from azee_agent import windows_launcher
    config = tmp_path / "agent.json"
    config.write_text("existing-state-not-to-overwrite")
    monkeypatch.setattr(windows_launcher, "Agent", lambda _: SimpleNamespace(config={"server": "https://other.example.com/api"}))
    monkeypatch.setattr(windows_launcher.tk, "Tk", lambda: pytest.fail("Cross-server enrollment must fail before GUI or monitoring"))
    with pytest.raises(AgentError, match="another server"):
        windows_launcher.wizard(payload(), config)
    assert config.read_text() == "existing-state-not-to-overwrite"
