import io
import zipfile
import uuid

from azee.label_metadata import assess_metadata, run_inspection
from test_platform import system, enroll

EXTERNAL = '11111111-1111-4111-8111-111111111111'


def document(enabled='true'):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr('[Content_Types].xml', '<Types/>')
        archive.writestr('word/document.xml', '<document/>')
        archive.writestr('docProps/custom.xml', f'<Properties><property name="MSIP_Label_{EXTERNAL}_Enabled"><value>{enabled}</value></property></Properties>')
    return stream.getvalue()


def test_catalog_auth_versioning_mapping_and_metadata_privacy(system):
    app, client, headers = system
    _, device, _ = enroll(client, headers)
    body = {'name': 'Synthetic restricted', 'level': 'restricted', 'external_ids': [EXTERNAL], 'property_matches': []}
    assert client.post('/api/classification-labels', json=body).status_code == 401
    assert client.post('/api/classification-labels', headers=device, json=body).status_code == 401
    label = client.post('/api/classification-labels', headers=headers, json=body).json()
    assert label['revision'] == 1
    duplicate = client.post('/api/classification-labels', headers=headers, json=body)
    assert duplicate.status_code == 409
    updated = client.put('/api/classification-labels/'+label['id'], headers=headers, json=body | {'name': 'Renamed', 'revision': 1})
    assert updated.status_code == 200 and updated.json()['revision'] == 2
    assert client.put('/api/classification-labels/'+label['id'], headers=headers, json=body | {'revision': 1}).status_code == 409
    report = run_inspection(document(), 'renamed.bin', [updated.json()])
    assert report['status'] == 'inspected' and report['authoritative'] is False
    assert report['mapped_labels'][0]['id'] == label['id']
    assert assess_metadata(document('false'), 'file.docx', [label])['mapped_labels'] == []
    history = client.get('/api/classification-labels/'+label['id']+'/history', headers=headers).json()
    assert len(history['items']) == 2


def test_label_claim_policy_only_adds_restrictions_and_failed_metadata_not_clean(system):
    _, client, headers = system
    identifier, device, _ = enroll(client, headers)
    label = client.post('/api/classification-labels', headers=headers, json={'name': 'Restricted', 'level': 'restricted'}).json()
    policy = {'name': 'Block labeled files', 'enabled': True, 'mode': 'enforce', 'action': 'block', 'conditions': {'classification_label_ids': [label['id']]}}
    created = client.post('/api/policies', headers=headers, json=policy)
    assert created.status_code == 201, created.text
    policy_id = created.json()['id']
    original_version = created.json()['version']
    updated = client.put('/api/classification-labels/'+label['id'], headers=headers,
                         json={'name': 'Restricted revised', 'level': 'restricted', 'revision': 1})
    assert updated.status_code == 200
    linked = client.get('/api/policies/'+policy_id+'/history', headers=headers)
    assert linked.status_code == 200 and linked.json()['items'][0]['version'] == original_version + 1
    event = {'client_event_id': str(uuid.uuid4()), 'channel': 'managed_transfer', 'operation': 'copy', 'filename': 'sample.txt', 'text': 'ordinary content', 'classification_label_ids': [label['id']], 'classification_label_status': 'valid'}
    matched = client.post('/api/agent/evaluate', headers=device, json=event)
    assert matched.status_code == 200 and matched.json()['action'] == 'block'
    assert matched.json()['findings'][0]['trust'] == 'unverified_metadata'
    failure = client.post('/api/agent/evaluate', headers=device, json=event | {'classification_label_ids': [], 'classification_label_status': 'invalid'}).json()
    assert failure['inspection_complete'] is False and failure['action'] == 'block'
    assert client.post('/api/policies', headers=headers, json=policy | {'name': 'Unsafe exception', 'action': 'allow'}).status_code == 422
    assert client.delete('/api/classification-labels/'+label['id']+'?revision=2', headers=headers).status_code == 409


def test_malformed_metadata_and_encrypted_pdf_are_not_clean():
    from pypdf import PdfWriter
    writer = PdfWriter(); writer.add_blank_page(width=10, height=10); writer.encrypt('synthetic')
    output = io.BytesIO(); writer.write(output)
    assert assess_metadata(output.getvalue(), 'encrypted.pdf', [])['status'] == 'failed'
    assert assess_metadata(b'PK\x03\x04broken', 'file.docx', [])['status'] == 'failed'


def test_public_tag_never_suppresses_content_and_label_level_policy_matches(system):
    _, client, headers = system
    _, device, _ = enroll(client, headers)
    policy = {'name': 'Protect payment cards', 'enabled': True, 'mode': 'enforce', 'action': 'block', 'conditions': {'detectors': ['payment_card']}}
    assert client.post('/api/policies', headers=headers, json=policy).status_code == 201
    event = {'client_event_id': str(uuid.uuid4()), 'channel': 'managed_transfer', 'operation': 'copy', 'filename': 'sample.txt', 'text': '4111 1111 1111 1111', 'classification_level': 'public', 'classification_label_status': 'valid'}
    response = client.post('/api/agent/evaluate', headers=device, json=event).json()
    assert response['action'] == 'block' and response['matched']
    assert client.post('/api/policies', headers=headers, json=policy | {'name': 'Protect restricted tags', 'conditions': {'classification_levels': ['restricted']}}).status_code == 201
    response = client.post('/api/agent/evaluate', headers=device, json=event | {'text': 'ordinary', 'classification_level': 'restricted'}).json()
    assert response['action'] == 'block' and response['matched']
