"""Conservative endpoint health from existing reports, never protection attestation."""
from datetime import datetime, timezone

from fastapi import Depends, HTTPException
from sqlalchemy import select

from .db import Config, Endpoint, Event
from .device_inventory import policy_view
from .services import policy_version

FRESH_SECONDS = 180


def fresh(stamp, clock):
    try:
        value = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        age = (clock - value).total_seconds()
        return value.tzinfo is not None and -60 <= age <= FRESH_SECONDS
    except (AttributeError, TypeError, ValueError):
        return False


def report(db, endpoint, clock=None):
    clock = clock or datetime.now(timezone.utc)
    online = not endpoint.revoked and fresh(endpoint.last_seen, clock)
    checks = []
    def add(identifier, label, status, detail, stamp=None):
        checks.append({'id': identifier, 'label': label, 'status': status, 'detail': detail, 'reported_at': stamp})
    add('agent', 'File monitoring agent', 'revoked' if endpoint.revoked else 'online' if online else 'offline',
        'Enrollment revoked.' if endpoint.revoked else 'Recent endpoint contact; only authorized folders are observed.' if online else 'No recent file-agent contact. The device-control service may operate separately.', endpoint.last_seen)
    ocr = 'local_document_ocr' in (endpoint.capabilities or [])
    add('ocr', 'Endpoint OCR', 'configured' if online and ocr else 'stale' if ocr else 'not_reported',
        'OCR runtime configuration was reported. Recognition and complete coverage must be checked per document.' if ocr else 'Endpoint OCR configuration has not been reported; server OCR does not prove endpoint OCR readiness.', endpoint.last_seen if ocr else None)
    device = policy_view(db, endpoint.id)
    result = device['result']
    service_fresh = bool(result and result.get('runtime') == 'service' and fresh(result.get('reported_at'), clock) and not endpoint.revoked)
    if service_fresh:
        states = [result.get('usb_write'), result.get('wpd_write')]
        failure = next((state for state in states if state in {'failed', 'conflict', 'administrator_required', 'unsupported'}), None)
        status = failure if failure in {'failed', 'conflict', 'unsupported'} else 'pending' if failure or device['pending'] else 'configured_pending_verification'
        if not failure and not device['pending'] and all(device['desired'][key] == 'unmanaged' for key in ('usb_write', 'wpd_write')):
            status = 'reported'
        detail = 'Recent service report received. Windows configuration is not proof that an actual transfer was blocked.'
    else:
        status = 'stale' if result and result.get('runtime') == 'service' else 'not_reported'
        detail = 'No recent installed-service report. Run one-time setup or check Windows Services.'
    add('device_service', 'Device-control service', status, detail, result.get('reported_at') if result and result.get('runtime') == 'service' else None)
    current = policy_version(db)
    sync_status = 'stale' if not online else 'outdated' if endpoint.policy_version != current else 'current'
    add('policy_sync', 'Policy synchronization', sync_status,
        f'Reported classification cache version {endpoint.policy_version or 0} of {current}. Managed transfers use the live server decision.', endpoint.last_seen)
    event = db.scalar(select(Event).where(Event.endpoint_id == endpoint.id).order_by(Event.created_at.desc(), Event.id.desc()).limit(1))
    if event:
        decision = event.body.get('decision') or {}
        scan = decision.get('scan_status')
        if scan == 'scanned_no_findings':
            scan = 'scanned_clean'
        allowed = {'scanned_clean', 'scanned_findings', 'partial', 'failed', 'unscannable'}
        status = scan if scan in allowed else 'not_reported'
        if status == 'unscannable':
            status = 'failed'
        add('last_inspection', 'Last file inspection', status, 'Latest stored inspection result only; this does not demonstrate coverage of every file or transfer.', event.created_at)
    else:
        add('last_inspection', 'Last file inspection', 'not_reported', 'No file inspection has been reported. Use a synthetic sample in an authorized folder.')
    attention = {'revoked', 'offline', 'stale', 'outdated', 'pending', 'failed', 'partial', 'conflict', 'unsupported'}
    overall = 'needs_attention' if any(check['status'] in attention for check in checks) else 'not_reported' if any(check['status'] == 'not_reported' for check in checks) else 'reported'
    return {'endpoint_id': endpoint.id, 'overall': overall, 'checks': checks, 'evaluated_at': clock.isoformat(), 'attribution': 'endpoint-reported'}


def register(app, factory, require_user):
    @app.get('/api/endpoints/{identifier}/health')
    def endpoint_health(identifier: str, user=Depends(require_user)):
        with factory() as db:
            endpoint = db.get(Endpoint, identifier)
            if not endpoint:
                raise HTTPException(404, 'Endpoint not found')
            return report(db, endpoint)
