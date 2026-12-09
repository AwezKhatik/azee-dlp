from unittest.mock import Mock
import pytest
from azee_agent.core import AgentError
from azee_agent.managed_actions import release_text


@pytest.mark.parametrize('action', ['clipboard', 'print'])
@pytest.mark.parametrize('decision', ['block', 'warn', 'unknown'])
def test_denials_never_touch_operating_system(action, decision):
    agent = Mock()
    agent.api.call.return_value = {'action': decision, 'inspection_complete': True}
    sink = Mock()
    try:
        result = release_text(agent, b'synthetic', action, 'Test printer', sink)
        assert result['released'] is False
    except AgentError:
        assert decision == 'unknown'
    sink.assert_not_called()


@pytest.mark.parametrize('decision', [{'action': 'allow'}, {'action': 'allow', 'inspection_complete': False}])
def test_incomplete_is_not_allow(decision):
    agent = Mock()
    agent.api.call.return_value = decision
    sink = Mock()
    with pytest.raises(AgentError):
        release_text(agent, b'synthetic', 'clipboard', sink=sink)
    sink.assert_not_called()


def test_approved_snapshot_and_receipt_recorded():
    agent = Mock()
    agent.api.call.return_value = {'action': 'allow', 'inspection_complete': True, 'decision_receipt': 'opaque'}
    agent.submit.return_value = {'queued': False}
    sink = Mock()
    assert release_text(agent, b'synthetic', 'print', 'Test printer', sink)['released']
    sink.assert_called_once_with('print', b'synthetic', 'Test printer')
    event = agent.submit.call_args.args[0]
    assert event['enforcement'] == 'allowed' and event['decision_receipt'] == 'opaque'


def test_sink_failure_records_failed_not_allowed():
    agent = Mock()
    agent.api.call.return_value = {'action': 'allow', 'inspection_complete': True}
    with pytest.raises(AgentError):
        release_text(agent, b'synthetic', 'clipboard', sink=Mock(side_effect=OSError()))
    assert agent.submit.call_args.args[0]['enforcement'] == 'failed'
