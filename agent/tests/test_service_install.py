import hashlib
from pathlib import Path
from unittest.mock import Mock

import pytest

from azee_agent import service_install as install
from azee_agent.core import AgentError


def environment(tmp_path, monkeypatch):
    source = tmp_path / 'delivery'
    source.mkdir()
    binary = source / 'Azee-DLP-Device-Service.exe'
    content = b'MZ' + b'synthetic-not-executed' * 100
    binary.write_bytes(content)
    roots = tmp_path / 'programfiles', tmp_path / 'programdata'
    for root in roots:
        root.mkdir()
    api = Mock(server='https://dlp.example/api', token='t'*43)
    api.call.return_value = {'revision': 0, 'inventory_enabled': False, 'usb_write': 'unmanaged', 'wpd_write': 'unmanaged'}
    monkeypatch.setattr(install, '_admin', Mock())
    monkeypatch.setattr(install, 'worker_api', Mock(return_value=api))
    monkeypatch.setattr(install, 'machine_paths', lambda: roots)
    monkeypatch.setattr(install, '_secure_directories', Mock())
    monkeypatch.setattr(install, '_existing', Mock(return_value=False))
    monkeypatch.setattr(install, '_atomic', Mock())
    monkeypatch.setattr(install, '_sc', Mock())
    monkeypatch.setattr('azee_agent.device_service.wait_running', lambda _: True)
    return source, roots, {'service_sha256': hashlib.sha256(content).hexdigest()}


def test_service_digest_failure_precedes_persistent_changes(tmp_path, monkeypatch):
    source, _, payload = environment(tmp_path, monkeypatch)
    payload['service_sha256'] = '0'*64
    with pytest.raises(AgentError, match='integrity'):
        install.install(tmp_path / 'agent.json', payload, source / 'connector.exe')
    install._secure_directories.assert_not_called()
    install._sc.assert_not_called()
    install._atomic.assert_not_called()


def test_install_fixed_service_and_private_config_no_credentials_in_commands(tmp_path, monkeypatch):
    source, roots, payload = environment(tmp_path, monkeypatch)
    assert install.install(tmp_path / 'agent.json', payload, source / 'connector.exe')['installed']
    arguments = repr(install._sc.call_args_list)
    assert 't'*43 not in arguments
    assert 'LocalSystem' in arguments and 'auto' in arguments
    assert all(call.args[1] == install.NAME for call in install._sc.call_args_list)
    paths = [call.args[0] for call in install._atomic.call_args_list]
    assert paths == [roots[0] / 'Azee-DLP-Device-Service.exe', roots[1] / 'device-service.json']
    calls = [call.args for call in install._sc.call_args_list]
    permissions = next(call[2] for call in calls if call[0] == 'sdset')
    assert '(A;;CCLCSWLORC;;;BU)' in permissions
    assert ('failureflag', install.NAME, '1') in calls
    assert next(i for i, call in enumerate(calls) if call[0] == 'sdset') < next(i for i, call in enumerate(calls) if call[0] == 'start')


def test_install_does_not_report_success_if_service_fails_startup(tmp_path, monkeypatch):
    source, _, payload = environment(tmp_path, monkeypatch)
    monkeypatch.setattr('azee_agent.device_service.wait_running', lambda _: False)
    with pytest.raises(AgentError, match='running state'):
        install.install(tmp_path / 'agent.json', payload, source / 'connector.exe')


def test_uninstall_restoration_conflict_preserves_service_and_credentials(tmp_path, monkeypatch):
    _, roots, _ = environment(tmp_path, monkeypatch)
    config = roots[1] / 'device-service.json'
    config.write_text('synthetic')
    monkeypatch.setattr(install, '_existing', Mock(return_value=True))
    monkeypatch.setattr(install, '_stop', Mock())
    monkeypatch.setattr(install.devices, '_Registry', Mock())
    monkeypatch.setattr(install.devices, '_journal', Mock(return_value={'stage': 'applied'}))
    monkeypatch.setattr(install.devices, 'rollback_control', Mock(side_effect=install.devices.DeviceControlError('conflict')))
    with pytest.raises(install.devices.DeviceControlError):
        install.uninstall(True)
    assert config.exists()
    install._sc.assert_not_called()


def test_explicit_keep_uninstall_never_changes_restrictions(tmp_path, monkeypatch):
    _, roots, _ = environment(tmp_path, monkeypatch)
    monkeypatch.setattr(install.devices, 'rollback_control', Mock())
    install.uninstall(False)
    install.devices.rollback_control.assert_not_called()
