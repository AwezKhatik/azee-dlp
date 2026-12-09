"""Opt-in content-bound local labels. Claims never replace content inspection."""
import hashlib
import json
import os
from pathlib import Path
from datetime import datetime, timezone
import uuid
import re

from cryptography.fernet import InvalidToken

LEVELS = {'public': 0, 'internal': 1, 'confidential': 2, 'restricted': 3}
ATTRIBUTE = 'user.azee_dlp.classification'
STREAM = ':AzeeDLP.Classification'
MAX_TAG = 16384


class LabelError(ValueError):
    pass


def _path(agent, path):
    from .core import authorized, reject_links
    path = reject_links(Path(path))
    if ':' in path.name:
        raise LabelError('Label targets must be ordinary files, not alternate streams')
    authorized(path, agent.config['roots'])
    if not path.is_file():
        raise LabelError('Choose an existing authorized file')
    return path


def _read(path):
    if os.name == 'nt':
        try:
            with open(str(path)+STREAM, 'rb') as source:
                return source.read(MAX_TAG+1)
        except FileNotFoundError:
            return None
    if not hasattr(os, 'getxattr'):
        raise LabelError('Persistent labels are unsupported on this platform')
    try:
        return os.getxattr(path, ATTRIBUTE, follow_symlinks=False)
    except OSError as error:
        import errno
        if error.errno in {getattr(errno, 'ENODATA', -1), getattr(errno, 'ENOATTR', -2)}:
            return None
        raise LabelError('Filesystem attributes are unavailable') from None


def _write(path, value):
    if len(value) > MAX_TAG:
        raise LabelError('Classification tag exceeds its storage limit')
    try:
        if os.name == 'nt':
            with open(str(path)+STREAM, 'wb') as output:
                output.write(value)
                output.flush()
                os.fsync(output.fileno())
        elif hasattr(os, 'setxattr'):
            os.setxattr(path, ATTRIBUTE, value, follow_symlinks=False)
        else:
            raise LabelError('Persistent labels are unsupported on this platform')
    except OSError:
        raise LabelError('Filesystem does not permit classification metadata writes') from None


def _digest(agent, path):
    from .core import read_file
    return hashlib.sha256(read_file(path, agent.config['roots'], agent.config.get('max_file_bytes', 16*1024*1024))).hexdigest()


def read_label(agent, path, digest=None):
    path = _path(agent, path)
    raw = _read(path)
    if raw is None:
        return {'status': 'not_labeled'}
    if len(raw) > MAX_TAG:
        return {'status': 'invalid'}
    try:
        value = json.loads(agent.cipher.decrypt(raw, ttl=None))
        if (not isinstance(value, dict) or value.get('version') != 1 or value.get('level') not in LEVELS
                or value.get('source') not in {'manual', 'automatic', 'inherited'} or type(value.get('policy_version')) is not int
                or not isinstance(value.get('label_ids'), list) or len(value['label_ids']) > 30
                or any(str(uuid.UUID(item)) != item for item in value['label_ids'])):
            return {'status': 'invalid'}
        if (set(value) != {'version','sha256','level','label_ids','source','policy_version','updated_at','inherited_from'}
                or not isinstance(value['inherited_from'], list) or len(value['inherited_from']) > 30
                or any(not isinstance(item, str) or not re.fullmatch('[a-f0-9]{64}', item) for item in value['inherited_from'])):
            return {'status': 'invalid'}
        if value.get('sha256') != (digest or _digest(agent, path)):
            return {'status': 'stale', 'detail': 'File content changed; previous label is not trusted'}
        return {'status': 'valid', 'claim': value, 'trust': 'local_endpoint_claim'}
    except (InvalidToken, ValueError, TypeError, KeyError, AttributeError):
        return {'status': 'invalid'}


def write_label(agent, path, level, label_ids=(), source='manual', inherited_from=()):
    if level not in LEVELS or source not in {'manual', 'automatic', 'inherited'}:
        raise LabelError('Choose a supported classification level and source')
    if len(label_ids) > 30 or len(inherited_from) > 30:
        raise LabelError('Too many classification references')
    if any(not isinstance(item, str) or not re.fullmatch('[a-f0-9]{64}', item) for item in inherited_from):
        raise LabelError('Inheritance references must be content hashes')
    try:
        ids = sorted({str(uuid.UUID(item)) for item in label_ids})
    except (ValueError, TypeError, AttributeError):
        raise LabelError('Classification label IDs must be UUIDs') from None
    path = _path(agent, path)
    digest = _digest(agent, path)
    current = read_label(agent, path, digest)
    # Automatic operations cannot lower a valid manual/inherited classification.
    if current.get('status') == 'valid' and source != 'manual':
        old = current['claim']
        if LEVELS[old['level']] > LEVELS[level]:
            level = old['level']
        ids = sorted(set(ids) | set(old['label_ids']))
    if len(ids) > 30:
        raise LabelError('Too many inherited labels; review the classifications')
    claim = {'version': 1, 'sha256': digest, 'level': level, 'label_ids': ids, 'source': source,
             'policy_version': agent.config.get('policy_version', 0), 'updated_at': datetime.now(timezone.utc).isoformat(),
             'inherited_from': list(inherited_from)}
    comparable = ('sha256', 'level', 'label_ids', 'source', 'policy_version', 'inherited_from')
    if current.get('status') == 'valid' and all(current['claim'].get(key) == claim[key] for key in comparable):
        return {'status': 'unchanged', 'level': level}
    _write(path, agent.cipher.encrypt(json.dumps(claim, separators=(',', ':')).encode()))
    if _digest(agent, path) != digest:
        raise LabelError('File changed while tagging; the tag is stale and must not be used')
    return {'status': 'written', 'level': level, 'trust': 'local_endpoint_claim'}


def inherit_labels(agent, sources, destination):
    if not 1 <= len(sources) <= 30:
        raise LabelError('Select 1–30 authorized source files')
    claims = []
    for source in sources:
        result = read_label(agent, source)
        if result['status'] != 'valid':
            raise LabelError('Every source must have a valid content-bound label')
        claims.append(result['claim'])
    level = max((claim['level'] for claim in claims), key=LEVELS.get)
    ids = sorted({identifier for claim in claims for identifier in claim['label_ids']})
    return write_label(agent, destination, level, ids, 'inherited', [claim['sha256'] for claim in claims])
