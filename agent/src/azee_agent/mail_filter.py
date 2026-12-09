"""Pre-delivery MIME filter. stdout contains the original message only on allow.

The integrating MTA must honor the exit status and must not bypass this filter.
This module never sends mail or opens a listening/relay socket.
"""
from __future__ import annotations

import argparse
import contextlib
from email import policy
from email.parser import BytesParser
import getpass
import hashlib
import os
from pathlib import Path
import sys
import uuid

from .core import Agent, AgentError, MAX_FILE_BYTES, MAX_TEXT_BYTES, extract, utcnow

MAX_PARTS = 64
MAX_DEPTH = 10
MAX_RECIPIENTS = 100


class MessageUnavailable(AgentError):
    pass


def message_parts(raw):
    """Bound MIME expansion; never silently skip encrypted or unsupported parts."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_FILE_BYTES:
        raise MessageUnavailable('Message is empty or exceeds the inspection limit')
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
        headers = '\n'.join(f'{name}: {value}' for name, value in message.items())
        if len(headers.encode('utf-8')) > MAX_TEXT_BYTES:
            raise MessageUnavailable('Message headers exceed the inspection limit')
        result = [('message-headers.txt', headers)]
        pending = [(message, 0)]
        count = total = 0
        while pending:
            part, depth = pending.pop()
            count += 1
            if count > MAX_PARTS or depth > MAX_DEPTH or part.defects:
                raise MessageUnavailable('Malformed or excessively complex MIME message')
            kind = part.get_content_type()
            if kind in {'multipart/encrypted', 'application/pkcs7-mime', 'application/x-pkcs7-mime'}:
                raise MessageUnavailable('Encrypted mail requires decryption before this filter')
            if part.is_multipart():
                children = list(part.iter_parts())
                if len(children) + count > MAX_PARTS:
                    raise MessageUnavailable('Message has too many MIME parts')
                pending.extend((child, depth + 1) for child in reversed(children))
                continue
            data = part.get_payload(decode=True)
            if data is None or part.defects:
                raise MessageUnavailable('MIME transfer decoding failed')
            total += len(data)
            if total > MAX_FILE_BYTES:
                raise MessageUnavailable('Decoded message exceeds the inspection limit')
            name = part.get_filename() or ('body.html' if kind == 'text/html' else 'body.txt')
            name = name.replace('\\', '/').rsplit('/', 1)[-1]
            if not name or len(name) > 500:
                raise MessageUnavailable('Invalid attachment filename')
            if kind in {'text/plain', 'text/html'}:
                text = data.decode(part.get_content_charset() or 'us-ascii', errors='strict')
                if '\x00' in text or len(text.encode('utf-8')) > MAX_TEXT_BYTES:
                    raise MessageUnavailable('Invalid or oversized mail text')
                result.append((name, text))
                if kind == 'text/html':
                    # Inspect rendered text as well as markup (entities and split tags).
                    from html.parser import HTMLParser
                    class VisibleText(HTMLParser):
                        def __init__(self):
                            super().__init__(convert_charrefs=True)
                            self.fragments = []
                        def handle_data(self, text):
                            self.fragments.append(text)
                    parser = VisibleText()
                    parser.feed(text)
                    result.append(('rendered-body.txt', ''.join(parser.fragments)))
            else:
                if not part.get_filename():
                    raise MessageUnavailable('Non-text MIME part requires a filename')
                metadata = {}
                text = extract(data, name, metadata=metadata)
                if metadata.get('inspection_status', 'inspected') != 'inspected':
                    raise MessageUnavailable('Attachment inspection is incomplete')
                result.append((name, text))
        return result
    except (UnicodeError, LookupError, ValueError, RecursionError) as exc:
        raise MessageUnavailable('Message parsing or character decoding failed') from exc


def inspect_message(agent, raw, recipients):
    if (not isinstance(recipients, list) or not 1 <= len(recipients) <= MAX_RECIPIENTS
            or any(not isinstance(r, str) or not 1 <= len(r) <= 254 or '@' not in r
                   or any(c.isspace() or ord(c) < 32 for c in r) for r in recipients)):
        raise MessageUnavailable('Supply the actual SMTP envelope recipients')
    parts = message_parts(raw)
    digest = hashlib.sha256(raw).hexdigest()
    events = []
    denied = False
    for recipient in dict.fromkeys(recipients):
        for index, (name, text) in enumerate(parts):
            event = {'client_event_id': str(uuid.uuid4()), 'occurred_at': utcnow(),
                     'channel': 'managed_transfer', 'operation': 'mail_filter',
                     'filename': name, 'file_sha256': digest, 'file_size': len(raw),
                     'text': text, 'destination': recipient, 'application': 'azee-mail-filter',
                     'username': getpass.getuser(), 'groups': [], 'enforcement': 'observed'}
            decision = agent.api.call('/agent/evaluate', event)
            if (decision.get('action') not in {'allow', 'audit', 'warn', 'block'}
                    or decision.get('inspection_complete') is not True):
                raise MessageUnavailable('Authoritative complete inspection is unavailable')
            receipt = decision.get('decision_receipt')
            if isinstance(receipt, str):
                event['decision_receipt'] = receipt
            denied |= decision['action'] in {'warn', 'block'}
            events.append(event)
    # Do not emit any message bytes until every recipient and part has passed.
    # Recording a decision is not a claim that the downstream MTA delivered mail.
    for event in events:
        event['enforcement'] = 'blocked' if denied else 'observed'
        agent.submit(event)
    return {'allowed': not denied, 'message_sha256': digest,
            'inspections': len(events), 'delivery_confirmed': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--recipient', action='append', required=True,
                        help='Actual SMTP envelope recipient; repeat for every recipient')
    parser.add_argument('--authorize-content-upload', action='store_true', required=True)
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_FILE_BYTES + 1)
        # Third-party parsers must not contaminate the message pipeline.
        with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
            result = inspect_message(Agent(args.config), raw, args.recipient)
        if not result['allowed']:
            print('Azee-DLP: message withheld by policy', file=sys.stderr)
            return 69  # EX_UNAVAILABLE; MTA must reject, not deliver the original.
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.flush()
        return 0
    except (AgentError, OSError, ValueError, KeyError):
        # No sensitive content, server response or address in diagnostics.
        print('Azee-DLP: inspection unavailable; defer delivery', file=sys.stderr)
        return 75  # EX_TEMPFAIL; never treat inspection failure as allow.


if __name__ == '__main__':
    raise SystemExit(main())
