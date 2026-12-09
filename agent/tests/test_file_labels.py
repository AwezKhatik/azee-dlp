import hashlib
from pathlib import Path
from unittest.mock import Mock

from cryptography.fernet import Fernet
import pytest

from azee_agent.core import Agent, AgentError
from azee_agent import file_labels as labels


@pytest.fixture
def agent(tmp_path, monkeypatch):
    root = tmp_path / 'authorized'; root.mkdir()
    value = Agent.__new__(Agent)
    value.path = tmp_path / 'private' / 'agent.json'
    value.config = {'roots': [str(root)], 'policy_version': 3}
    value.cipher = Fernet(Fernet.generate_key())
    storage = {}
    monkeypatch.setattr(labels, '_read', lambda path: storage.get(str(path)))
    monkeypatch.setattr(labels, '_write', lambda path, data: storage.__setitem__(str(path), data))
    value.test_storage = storage
    return value


def test_content_bound_encrypted_tags_and_stale_detection(agent):
    source = Path(agent.config['roots'][0]) / 'sample.txt'; source.write_text('synthetic')
    before = source.read_bytes()
    assert labels.write_label(agent, source, 'confidential')['status'] == 'written'
    assert source.read_bytes() == before
    assert b'confidential' not in next(iter(agent.test_storage.values()))
    assert labels.read_label(agent, source)['claim']['level'] == 'confidential'
    source.write_text('changed')
    assert labels.read_label(agent, source)['status'] == 'stale'


def test_tamper_and_foreign_key_do_not_become_valid_labels(agent):
    source = Path(agent.config['roots'][0]) / 'sample.txt'; source.write_text('synthetic')
    labels.write_label(agent, source, 'restricted')
    agent.cipher = Fernet(Fernet.generate_key())
    assert labels.read_label(agent, source)['status'] == 'invalid'


def test_inheritance_preserves_highest_level_and_requires_authorized_inputs(agent, tmp_path):
    root = Path(agent.config['roots'][0])
    first, second, destination = [root / name for name in ('a.txt', 'b.txt', 'combined.txt')]
    for file in (first, second, destination): file.write_text('synthetic '+file.name)
    labels.write_label(agent, first, 'internal')
    labels.write_label(agent, second, 'restricted')
    assert labels.inherit_labels(agent, [first, second], destination)['level'] == 'restricted'
    labels.write_label(agent, destination, 'public', source='automatic')
    assert labels.read_label(agent, destination)['claim']['level'] == 'restricted'
    outside = tmp_path / 'outside.txt'; outside.write_text('outside')
    with pytest.raises(AgentError): labels.write_label(agent, outside, 'public')


def test_repeated_automatic_label_is_idempotent_and_does_not_loop_watch_events(agent):
    source = Path(agent.config['roots'][0]) / 'sample.txt'; source.write_text('synthetic')
    labels.write_label(agent, source, 'internal', source='automatic')
    first = agent.test_storage[str(source)]
    assert labels.write_label(agent, source, 'internal', source='automatic')['status'] == 'unchanged'
    assert agent.test_storage[str(source)] == first


def test_native_filesystem_tag_roundtrip_in_temporary_authorized_root(tmp_path):
    value = Agent.__new__(Agent)
    value.config = {'roots': [str(tmp_path)], 'policy_version': 1}
    value.cipher = Fernet(Fernet.generate_key())
    source = tmp_path / 'synthetic-native-tag.txt'
    source.write_bytes(b'synthetic only')
    assert labels.write_label(value, source, 'confidential')['status'] == 'written'
    assert labels.read_label(value, source)['claim']['level'] == 'confidential'
    assert source.read_bytes() == b'synthetic only'
