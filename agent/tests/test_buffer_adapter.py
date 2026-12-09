from unittest.mock import Mock
import pytest
from azee_agent.core import Agent, AgentError, MAX_TEXT_BYTES


def test_buffer_adapter_requires_explicit_authorization_and_uses_existing_engine():
    agent = Agent.__new__(Agent); agent.api = Mock()
    with pytest.raises(AgentError): agent.inspect_buffer(b'synthetic')
    agent.api.call.assert_not_called()
    agent.api.call.return_value = {'action': 'block', 'matched': True}
    assert agent.inspect_buffer(b'synthetic', authorize=True)['action'] == 'block'
    path, event = agent.api.call.call_args.args
    assert path == '/agent/evaluate' and event['operation'] == 'inspect_buffer'
    assert event['application'] == 'azee-buffer-adapter'


@pytest.mark.parametrize('data', [b'\xff', b'binary\x00', b'x'*(MAX_TEXT_BYTES+1)], ids=['invalid-utf8', 'nul', 'over-limit'])
def test_invalid_buffers_fail_before_network(data):
    agent = Agent.__new__(Agent); agent.api = Mock()
    with pytest.raises(AgentError): agent.inspect_buffer(data, authorize=True)
    agent.api.call.assert_not_called()
