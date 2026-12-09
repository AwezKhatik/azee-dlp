"""Read-only Microsoft 365 discovery within an explicitly selected drive folder."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

from .core import Agent, AgentError, MAX_FILE_BYTES, NoRedirect, extract, utcnow

GRAPH = 'https://graph.microsoft.com/v1.0'


def segment(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9!_.-]{1,250}', value) or value in {'.', '..'}:
        raise AgentError('Invalid Microsoft 365 drive or item identifier')
    return urllib.parse.quote(value, safe='')


class GraphReader:
    def __init__(self, token, download_hosts):
        if not token or not token.isascii() or any(c.isspace() for c in token):
            raise AgentError('Microsoft Graph bearer token is unavailable')
        self.token = token
        self.download_hosts = set(download_hosts)
        if not self.download_hosts or any(not re.fullmatch(r'[a-z0-9][a-z0-9.-]+\.sharepoint\.com', host) for host in self.download_hosts):
            raise AgentError('Specify exact tenant SharePoint download hostnames; wildcards are forbidden')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                                 urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def _read(self, url, maximum, authenticated=False):
        headers = {'Accept': 'application/json'} if authenticated else {}
        if authenticated:
            headers['Authorization'] = 'Bearer ' + self.token
        try:
            with self.opener.open(urllib.request.Request(url, headers=headers), timeout=30) as response:
                data = response.read(maximum + 1)
                if len(data) > maximum:
                    raise AgentError('Cloud response exceeds the inspection limit')
                return data
        except (urllib.error.URLError, OSError, ValueError) as exc:
            # Includes 429: stop/defer the run rather than flooding the tenant.
            raise AgentError('Cloud request failed; retry this scan later') from None

    def listing(self, url, expected_path):
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or parsed.netloc != 'graph.microsoft.com'
                or parsed.path != expected_path or parsed.fragment):
            raise AgentError('Cloud pagination escaped the selected folder listing')
        try:
            result = json.loads(self._read(url, 4 * 1024 * 1024, authenticated=True))
            if not isinstance(result, dict) or not isinstance(result.get('value'), list):
                raise ValueError
            return result
        except (ValueError, UnicodeError):
            raise AgentError('Invalid Microsoft Graph listing') from None

    def content(self, item):
        url = item.get('@microsoft.graph.downloadUrl', '')
        parsed = urllib.parse.urlsplit(url)
        if (parsed.scheme != 'https' or parsed.hostname not in self.download_hosts
                or parsed.username or parsed.password or parsed.port not in {None, 443}
                or parsed.fragment):
            raise AgentError('Cloud download host is outside the configured tenant allowlist')
        # Preauthenticated URL: NEVER forward the Graph bearer token here.
        return self._read(url, MAX_FILE_BYTES)


def scan(agent, reader, drive_id, folder_id, max_items=1000):
    drive = segment(drive_id)
    segment(folder_id)
    if type(max_items) is not int or not 1 <= max_items <= 10000:
        raise AgentError('Cloud scan item limit must be 1–10000')
    pending = [folder_id]
    visited = set()
    seen_pages = set()
    counters = Counter()
    while pending:
        folder = pending.pop()
        if folder in visited:
            continue
        visited.add(folder)
        path = f'/v1.0/drives/{drive}/items/{segment(folder)}/children'
        url = 'https://graph.microsoft.com' + path + '?$top=100'
        while url:
            if url in seen_pages or len(seen_pages) >= 1000:
                raise AgentError('Cloud pagination repeated or exceeded the page budget')
            seen_pages.add(url)
            page = reader.listing(url, path)
            for item in page['value']:
                if counters['items_seen'] >= max_items:
                    return dict(counters) | {'complete': False, 'reason': 'item_limit'}
                counters['items_seen'] += 1
                if not isinstance(item, dict):
                    raise AgentError('Invalid cloud item')
                identifier = item.get('id')
                segment(identifier)
                # Shared shortcuts can escape the selected root/drive.
                if 'remoteItem' in item:
                    counters['unsupported'] += 1
                    continue
                if 'folder' in item:
                    pending.append(identifier)
                    continue
                name = item.get('name', '')
                size = item.get('size')
                if ('file' not in item or not isinstance(name, str) or not 1 <= len(name) <= 500
                        or type(size) is not int or not 0 <= size <= MAX_FILE_BYTES):
                    counters['unsupported'] += 1
                    continue
                data = reader.content(item)
                if len(data) != size:
                    counters['changed_during_scan'] += 1
                    continue
                metadata = {}
                try:
                    text = extract(data, name, metadata=metadata)
                except AgentError:
                    text = ''
                    metadata = {'method': 'mixed', 'engine': 'EasyOCR', 'inspection_status': 'failed',
                                'file_type': 'unknown', 'coverage': {}, 'segments': [],
                                'failures': [{'code': 'extraction_failed', 'source': {}}]}
                event = {'client_event_id': str(uuid.uuid4()), 'occurred_at': utcnow(),
                         'channel': 'discovery', 'operation': 'cloud_scan',
                         'filename': name, 'file_path': f'm365://{drive_id}/{identifier}',
                         'file_sha256': hashlib.sha256(data).hexdigest(), 'file_size': len(data),
                         'text': text, 'destination': '', 'application': 'azee-m365-scanner',
                         'username': '', 'groups': [], 'enforcement': 'observed',
                         'extraction': metadata or None}
                result = agent.submit(event)
                counters['queued' if result.get('queued') else 'reported'] += 1
                if metadata.get('inspection_status', 'inspected') != 'inspected' or result.get('inspection_complete') is False:
                    counters['incomplete'] += 1
            url = page.get('@odata.nextLink')
            if url is not None and not isinstance(url, str):
                raise AgentError('Invalid cloud pagination link')
    return dict(counters) | {'complete': not any(counters[key] for key in ('unsupported', 'changed_during_scan', 'queued', 'incomplete'))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--drive-id', required=True)
    parser.add_argument('--folder-id', required=True)
    parser.add_argument('--download-host', required=True, action='append')
    parser.add_argument('--max-items', type=int, default=1000)
    parser.add_argument('--authorize-content-upload', required=True, action='store_true')
    args = parser.parse_args(argv)
    try:
        reader = GraphReader(os.environ.get('AZEE_GRAPH_TOKEN', ''), args.download_host)
        report = scan(Agent(args.config), reader, args.drive_id, args.folder_id, args.max_items)
        print(json.dumps(report))
        return 0 if report['complete'] else 2
    except (AgentError, ValueError, KeyError, OSError):
        print('Microsoft 365 scan incomplete; check authorization, scope and connectivity.', file=__import__('sys').stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
