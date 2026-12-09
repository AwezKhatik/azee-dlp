from email.message import EmailMessage
from unittest.mock import Mock

import pytest

from azee_agent.core import AgentError
from azee_agent.mail_filter import inspect_message, message_parts, MessageUnavailable, MAX_FILE_BYTES


def mail(body='ordinary text'):
    message = EmailMessage()
    message['Subject'] = 'Synthetic test'
    message.set_content(body)
    return message


def agent(action='allow'):
    result = Mock()
    result.api.call.return_value = {'action': action, 'inspection_complete': True, 'decision_receipt': 'receipt'}
    return result


def test_all_recipients_and_parts_checked_before_release():
    endpoint = agent()
    raw = mail().as_bytes()
    result = inspect_message(endpoint, raw, ['a@example.test', 'b@example.test'])
    assert result['allowed'] and not result['delivery_confirmed']
    assert result['inspections'] == 4
    assert {call.args[1]['destination'] for call in endpoint.api.call.call_args_list} == {'a@example.test', 'b@example.test'}
    assert all(call.args[0]['enforcement'] == 'observed' for call in endpoint.submit.call_args_list)


@pytest.mark.parametrize('action', ['warn', 'block'])
def test_any_denied_part_withholds_entire_message(action):
    endpoint = agent()
    endpoint.api.call.side_effect = [{'action': 'allow', 'inspection_complete': True},
                                     {'action': action, 'inspection_complete': True}]
    assert not inspect_message(endpoint, mail().as_bytes(), ['a@example.test'])['allowed']
    assert all(call.args[0]['enforcement'] == 'blocked' for call in endpoint.submit.call_args_list)


@pytest.mark.parametrize('decision', [{'action': 'allow'}, {'action': 'allow', 'inspection_complete': False},
                                     {'action': 'unknown', 'inspection_complete': True}])
def test_incomplete_or_invalid_decisions_never_release(decision):
    endpoint = agent()
    endpoint.api.call.return_value = decision
    with pytest.raises(MessageUnavailable):
        inspect_message(endpoint, mail().as_bytes(), ['a@example.test'])


def test_outage_never_releases():
    endpoint = agent()
    endpoint.api.call.side_effect = AgentError('offline')
    with pytest.raises(AgentError):
        inspect_message(endpoint, mail().as_bytes(), ['a@example.test'])


def test_html_entities_and_split_tags_are_inspected():
    message = mail()
    message.add_alternative('<p>sec<b>ret</b>&#49;&#50;</p>', subtype='html')
    parts = message_parts(message.as_bytes())
    assert any(name == 'rendered-body.txt' and text.strip() == 'secret12' for name, text in parts)


def test_attachment_extraction_failure_is_not_silently_skipped(monkeypatch):
    message = mail()
    message.add_attachment(b'not-readable', maintype='application', subtype='octet-stream', filename='data.bin')
    monkeypatch.setattr('azee_agent.mail_filter.extract', Mock(side_effect=AgentError('unsupported')))
    endpoint = agent()
    with pytest.raises(AgentError):
        inspect_message(endpoint, message.as_bytes(), ['a@example.test'])
    endpoint.api.call.assert_not_called()


def test_malformed_base64_rejected():
    with pytest.raises(MessageUnavailable):
        message_parts(b'Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n%%%invalid%%%')


@pytest.mark.parametrize('raw', [b'', b'x' * (MAX_FILE_BYTES + 1),
    b'Content-Type: application/pkcs7-mime\r\n\r\nopaque'], ids=['empty', 'oversized', 'encrypted'])
def test_unsupported_messages_rejected(raw):
    with pytest.raises(MessageUnavailable):
        message_parts(raw)


def test_recipient_cannot_inject_headers():
    with pytest.raises(MessageUnavailable):
        inspect_message(agent(), mail().as_bytes(), ['a@example.test\r\nBcc: b@example.test'])


@pytest.mark.parametrize('action,exit_code', [('allow', 0), ('block', 69), ('warn', 69)])
def test_cli_emits_only_original_message_on_allow(monkeypatch, action, exit_code):
    import io
    from azee_agent import mail_filter
    raw = mail().as_bytes()
    output = io.BytesIO()
    monkeypatch.setattr(mail_filter.sys, 'stdin', Mock(buffer=io.BytesIO(raw)))
    monkeypatch.setattr(mail_filter.sys, 'stdout', Mock(buffer=output))
    monkeypatch.setattr(mail_filter, 'Agent', Mock(return_value=agent(action)))
    assert mail_filter.main(['--config', 'unused', '--recipient', 'a@example.test', '--authorize-content-upload']) == exit_code
    assert output.getvalue() == (raw if action == 'allow' else b'')
