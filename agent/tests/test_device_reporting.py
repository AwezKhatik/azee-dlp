"""Inventory consent and reporting remain separate from file monitoring."""
from unittest.mock import Mock, patch

import pytest

from azee_agent.core import Agent
from azee_agent.cli import main


def test_disabled_report_does_not_enumerate_hardware():
    agent = Agent.__new__(Agent)
    agent.config = {}
    agent.api = Mock()
    with patch.object(agent, "device_management_enabled", return_value=False), patch.object(agent, "device_inventory_enabled", return_value=False), patch("azee_agent.devices.inventory") as inventory:
        agent.report_devices()
    inventory.assert_not_called()
    path, snapshot = agent.api.call.call_args.args
    assert path == "/agent/devices"
    assert snapshot["status"] == "disabled"
    assert snapshot["devices"] == []


def test_enabled_report_uses_existing_authenticated_transport():
    agent = Agent.__new__(Agent)
    agent.config = {"device_inventory_enabled": True}
    agent.api = Mock()
    snapshot = {"status": "failed", "devices": [], "error_code": "enumeration_failed"}
    with patch.object(agent, "device_inventory_enabled", return_value=True), patch("azee_agent.devices.inventory", return_value=snapshot):
        agent.report_devices()
    agent.api.call.assert_called_once_with("/agent/devices", snapshot)


def test_apply_requires_machine_wide_acknowledgement_before_mutation():
    with patch("azee_agent.devices.apply_control") as apply:
        with pytest.raises(SystemExit) as error:
            main(["device-control", "apply", "--target", "usb"])
    assert error.value.code == 2
    apply.assert_not_called()


def test_control_status_does_not_require_enrollment():
    with patch("azee_agent.devices.control_status", return_value={"usb_write": "unconfigured"}) as status, patch("azee_agent.cli.Agent") as agent:
        assert main(["device-control", "status"]) == 0
    status.assert_called_once()
    agent.assert_not_called()


def test_running_agent_rereads_consent_and_suppresses_inflight_optout(tmp_path):
    import json
    agent = Agent.__new__(Agent)
    agent.path = tmp_path / "agent.json"
    agent.api = Mock()
    consent = tmp_path / "device-inventory.json"
    consent.write_text(json.dumps({"enabled": True}))
    assert agent.device_inventory_enabled()
    def scan(**kwargs):
        assert kwargs == {"enabled": True}
        consent.write_text(json.dumps({"enabled": False}))
        return {"status": "ready", "devices": [{"private": "inflight"}]}
    with patch("azee_agent.devices.inventory", side_effect=scan):
        agent.report_devices()
    assert agent.api.call.call_args.args[1]["status"] == "disabled"
    assert agent.api.call.call_args.args[1]["devices"] == []


def test_managed_heartbeat_fetches_inventory_preference_without_applying_controls(tmp_path):
    agent = Agent.__new__(Agent)
    agent.path = tmp_path / "agent.json"
    agent.config = {}
    agent._synced_policy_version = None
    agent.api = Mock()
    agent.api.call.side_effect = [{"version": 1, "policies": []}, {"policy_version": 1}, {"revision": 2, "inventory_enabled": True, "usb_write": "deny_write", "wpd_write": "unmanaged"}]
    agent.cipher = Mock()
    agent.cipher.encrypt.return_value = b"encrypted"
    with patch.object(agent, "device_management_enabled", return_value=True), patch.object(agent, "save"), patch.object(agent, "report_devices") as report, patch("azee_agent.core.write_private"), patch("azee_agent.devices.apply_control") as apply:
        agent.heartbeat()
    assert agent.managed_inventory_enabled is True
    report.assert_called_once()
    apply.assert_not_called()
    assert agent.api.call.call_args.args == ("/agent/device-policy",)
