"""Explicit, policy-gated clipboard and text printing commands, not OS hooks."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

from .core import Agent, AgentError, MAX_TEXT_BYTES, utcnow


def windows_text_sink(action, data, destination):
    if os.name != 'nt' or action not in {'clipboard', 'print'}:
        raise AgentError('This release adapter requires Windows')
    from .devices import _system_directory
    executable = str(Path(_system_directory()) / 'WindowsPowerShell/v1.0/powershell.exe')
    script = "$ErrorActionPreference='Stop'; [Console]::InputEncoding=[Text.UTF8Encoding]::new($false); $text=[Console]::In.ReadToEnd(); "
    script += 'Set-Clipboard -Value $text' if action == 'clipboard' else '$text | Out-Printer -Name $env:AZEE_MANAGED_PRINTER'
    environment = dict(os.environ)
    environment['AZEE_MANAGED_PRINTER'] = destination
    result = subprocess.run([executable, '-NoProfile', '-NonInteractive', '-Command', script],
                            input=data, capture_output=True, timeout=60, env=environment,
                            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode:
        raise AgentError('Windows did not confirm the managed action')


def release_text(agent, data, action, destination='', sink=windows_text_sink):
    if action not in {'clipboard', 'print'} or not isinstance(data, bytes) or not 0 < len(data) <= MAX_TEXT_BYTES:
        raise AgentError('Invalid managed text action or content size')
    try:
        text = data.decode('utf-8-sig')
    except UnicodeError:
        raise AgentError('Managed clipboard and printing require UTF-8 text') from None
    if '\x00' in text or not isinstance(destination, str) or len(destination) > 500:
        raise AgentError('Invalid managed text input')
    if action == 'print' and (not destination.strip() or any(ord(c) < 32 for c in destination)):
        raise AgentError('Select a printer explicitly')
    if action == 'clipboard':
        destination = 'windows-clipboard'
    event = {'client_event_id': str(uuid.uuid4()), 'occurred_at': utcnow(),
             'channel': 'managed_transfer', 'operation': 'managed_' + action,
             'filename': action + '.txt', 'file_sha256': hashlib.sha256(data).hexdigest(),
             'file_size': len(data), 'text': text, 'destination': destination,
             'application': 'azee-' + action + '-adapter', 'username': getpass.getuser(),
             'groups': [], 'enforcement': 'observed'}
    try:
        decision = agent.api.call('/agent/evaluate', event)
        if decision.get('action') not in {'allow', 'audit', 'warn', 'block'} or decision.get('inspection_complete') is not True:
            raise AgentError('Complete authoritative inspection is unavailable')
        if isinstance(decision.get('decision_receipt'), str):
            event['decision_receipt'] = decision['decision_receipt']
        if decision['action'] in {'warn', 'block'}:
            event['enforcement'] = 'blocked'
            agent.submit(event)
            return {'released': False, 'action': action}
        # Send the inspected snapshot, never reread source input after approval.
        sink(action, text.encode('utf-8'), destination)
    except (AgentError, OSError, subprocess.SubprocessError):
        event['enforcement'] = 'failed'
        agent.submit(event)
        raise AgentError('Managed action failed or was denied; check its status before retrying') from None
    event['enforcement'] = 'allowed'
    reporting = agent.submit(event)
    return {'released': True, 'action': action, 'reporting_queued': bool(reporting.get('queued'))}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('action', choices=['clipboard', 'print'])
    parser.add_argument('--printer', default='')
    parser.add_argument('--authorize-content-upload', required=True, action='store_true')
    args = parser.parse_args(argv)
    try:
        data = sys.stdin.buffer.read(MAX_TEXT_BYTES + 1)
        result = release_text(Agent(args.config), data, args.action, args.printer)
        print(json.dumps(result))
        return 0 if result['released'] else 2
    except (AgentError, OSError, ValueError, KeyError):
        print('Managed action unavailable; no successful release confirmed.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
