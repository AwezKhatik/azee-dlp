import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from azee_agent import device_worker as w
from azee_agent import device_policy
from azee_agent.core import AgentError


def config(tmp_path, **changes):
    path = tmp_path / "agent.json"
    value = {"server": "https://example.invalid", "token": "x" * 48}
    value.update(changes)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_worker_pins_connector_origin(tmp_path):
    path = config(tmp_path, server="https://other.invalid")
    with pytest.raises(AgentError, match="enrolled server"):
        w.worker_api(path, {"server_url": "https://example.invalid"})


def test_worker_pins_connector_ca(tmp_path):
    path = config(tmp_path, ca_certificate="untrusted")
    with pytest.raises(AgentError, match="approved certificate"):
        w.worker_api(path, {"server_url": "https://example.invalid"})


@pytest.mark.parametrize("token", ["short", "a" * 257, "bad\n" + "x" * 48, 123])
def test_worker_rejects_invalid_credentials(tmp_path, token):
    path = config(tmp_path, token=token)
    with pytest.raises(AgentError, match="credential is invalid"):
        w.worker_api(path, {"server_url": "https://example.invalid"})


def test_worker_credentials_captured_once(tmp_path):
    path = config(tmp_path)
    api = w.worker_api(path, {"server_url": "https://example.invalid"})
    path.write_text(json.dumps({"server": "https://attacker.invalid", "token": "y" * 48}), encoding="utf-8")
    assert api.server == "https://example.invalid/api"
    assert api.token == "x" * 48


def test_worker_rejects_oversized_config(tmp_path):
    path = config(tmp_path)
    path.write_text(" " * 65537, encoding="utf-8")
    with pytest.raises(AgentError, match="configuration is invalid"):
        w.worker_api(path, {"server_url": "https://example.invalid"})


def test_worker_requires_explicit_elevation(monkeypatch):
    monkeypatch.setattr(w, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(w.ctypes, "windll", SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: False)))
    monkeypatch.setattr(w, "worker_api", lambda *_: pytest.fail("must not read config"))
    with pytest.raises(AgentError, match="administrator approval"):
        w.run("unused", {}, 123)


def test_worker_stops_on_parent_exit_closes_handle(monkeypatch):
    monkeypatch.setattr(w, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(w.ctypes, "windll", SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: True)))
    api = object()
    monkeypatch.setattr(w, "worker_api", lambda *_: api)
    kernel = SimpleNamespace(OpenProcess=Mock(return_value=123), WaitForSingleObject=Mock(side_effect=[258, 0]), CloseHandle=Mock())
    monkeypatch.setattr(w.ctypes, "WinDLL", lambda *_args, **_kwargs: kernel)
    sync = Mock()
    monkeypatch.setattr(device_policy, "synchronize", sync)
    assert w.run("unused", {}, 999) == 0
    sync.assert_called_once_with(api)
    kernel.CloseHandle.assert_called_once_with(123)
    kernel.WaitForSingleObject.assert_any_call(123, 30000)


def test_worker_failure_preserves_state_without_raw_error(monkeypatch, capsys):
    monkeypatch.setattr(w, "os", SimpleNamespace(name="nt"))
    monkeypatch.setattr(w.ctypes, "windll", SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: True)))
    monkeypatch.setattr(w, "worker_api", lambda *_: object())
    kernel = SimpleNamespace(OpenProcess=Mock(return_value=123), WaitForSingleObject=Mock(side_effect=[258, 0]), CloseHandle=Mock())
    monkeypatch.setattr(w.ctypes, "WinDLL", lambda *_args, **_kwargs: kernel)
    monkeypatch.setattr(device_policy, "synchronize", Mock(side_effect=AgentError("raw private credential")))
    assert w.run("unused", {}, 999) == 0
    output = capsys.readouterr().out
    assert "existing restrictions preserved" in output
    assert "raw private credential" not in output
    kernel.CloseHandle.assert_called_once_with(123)


def test_launch_does_not_pass_credentials_to_command_line(monkeypatch):
    monkeypatch.setattr(w, "os", SimpleNamespace(name="nt", getpid=lambda: 123))
    monkeypatch.setattr(w.sys, "frozen", True, raising=False)
    monkeypatch.setattr(w.sys, "executable", r"C:\Program Files\Azee-DLP\agent.exe")
    shell = SimpleNamespace(ShellExecuteW=Mock(return_value=42))
    monkeypatch.setattr(w.ctypes, "WinDLL", lambda *_args, **_kwargs: shell)
    w.launch(r"C:\Users\User Name\.azee-dlp\agent.json")
    args = shell.ShellExecuteW.call_args.args
    assert args[1] == "runas"
    assert args[3] == '--device-policy-worker "C:\\Users\\User Name\\.azee-dlp\\agent.json" 123'


def test_launch_cancel_does_not_claim_success(monkeypatch):
    monkeypatch.setattr(w, "os", SimpleNamespace(name="nt", getpid=lambda: 123))
    monkeypatch.setattr(w.sys, "frozen", True, raising=False)
    shell = SimpleNamespace(ShellExecuteW=Mock(return_value=5))
    monkeypatch.setattr(w.ctypes, "WinDLL", lambda *_args, **_kwargs: shell)
    with pytest.raises(AgentError, match="remain pending"):
        w.launch("agent.json")
