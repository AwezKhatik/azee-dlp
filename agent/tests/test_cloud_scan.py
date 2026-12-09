from unittest.mock import Mock
import pytest
from azee_agent.cloud_scan import GraphReader, scan
from azee_agent.core import AgentError


def test_graph_pagination_cannot_exfiltrate_token():
    reader = GraphReader('synthetic-token', ['tenant.sharepoint.com'])
    reader._read = Mock()
    for url in ['https://attacker.test/v1.0/drives/d/items/f/children',
                'https://graph.microsoft.com/v1.0/drives/OTHER/items/f/children']:
        with pytest.raises(AgentError):
            reader.listing(url, '/v1.0/drives/d/items/f/children')
    reader._read.assert_not_called()


def test_download_never_receives_graph_bearer():
    reader = GraphReader('synthetic-token', ['tenant.sharepoint.com'])
    reader._read = Mock(return_value=b'abc')
    assert reader.content({'@microsoft.graph.downloadUrl': 'https://tenant.sharepoint.com/file?ticket=secret'}) == b'abc'
    assert reader._read.call_args.kwargs.get('authenticated', False) is False
    with pytest.raises(AgentError):
        reader.content({'@microsoft.graph.downloadUrl': 'https://attacker.test/file'})


def test_read_only_scanner_reports_bytes_and_does_not_follow_shortcuts(monkeypatch):
    monkeypatch.setattr('azee_agent.cloud_scan.extract', lambda data, name, metadata: data.decode())
    reader = Mock()
    reader.listing.return_value = {'value': [{'id': 'a', 'file': {}, 'name': 'a.txt', 'size': 3},
                                           {'id': 'shortcut', 'remoteItem': {}}]}
    reader.content.return_value = b'abc'
    agent = Mock()
    agent.submit.return_value = {}
    report = scan(agent, reader, 'drive', 'folder')
    assert report['reported'] == 1 and report['unsupported'] == 1 and not report['complete']
    event = agent.submit.call_args.args[0]
    assert event['channel'] == 'discovery' and event['enforcement'] == 'observed'
    assert event['file_path'] == 'm365://drive/a'
    assert event['text'] == 'abc'


def test_page_loop_fails_instead_of_hanging():
    reader = Mock()
    reader.listing.return_value = {'value': [], '@odata.nextLink': 'https://graph.microsoft.com/v1.0/drives/d/items/f/children?$top=100'}
    with pytest.raises(AgentError, match='pagination'):
        scan(Mock(), reader, 'd', 'f')


def test_limit_and_changed_files_are_not_reported_complete():
    reader = Mock()
    reader.listing.return_value = {'value': [{'id': 'a', 'file': {}, 'name': 'a.txt', 'size': 4}]}
    reader.content.return_value = b'abc'
    agent = Mock()
    report = scan(agent, reader, 'd', 'f')
    assert report['changed_during_scan'] == 1 and not report['complete']
    agent.submit.assert_not_called()
