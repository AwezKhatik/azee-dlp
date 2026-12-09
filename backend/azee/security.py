import base64
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import threading
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select, text
from .db import Audit, now


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class Security:
    def __init__(self, secret):
        master = secret.encode()
        self.encryption_key = hmac.new(master, b"azee-evidence-v1", hashlib.sha256).digest()
        self.audit_key = hmac.new(master, b"azee-audit-v1", hashlib.sha256).digest()
        self.match_key = hmac.new(master, b"azee-exact-match-v1", hashlib.sha256).digest()
        self.lock = threading.RLock()

    def encrypt(self, value, context):
        nonce = os.urandom(12)
        ciphertext = AESGCM(self.encryption_key).encrypt(nonce, canonical(value), context.encode())
        return base64.b64encode(nonce + ciphertext).decode()

    def decrypt(self, value, context):
        data = base64.b64decode(value)
        return json.loads(AESGCM(self.encryption_key).decrypt(data[:12], data[12:], context.encode()))

    def audit(self, db, actor, action, resource):
        # Callers hold the process lock through commit for SQLite. PostgreSQL
        # adds a cross-process transaction lock, serializing the entire chain.
        if db.bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(1667380581)"))
        elif db.bind.dialect.name == "sqlite":
            db.execute(text("UPDATE configuration SET key=key WHERE key='settings'"))
        last = db.scalar(select(Audit).order_by(Audit.id.desc()).limit(1))
        fields = {"created_at": now(), "actor": actor, "action": action, "resource": str(resource), "previous_hash": last.hash if last else "0" * 64}
        signature = hmac.new(self.audit_key, canonical(fields), hashlib.sha256).hexdigest()
        db.add(Audit(**fields, hash=signature))
        db.flush()

    def verify(self, rows):
        previous = "0" * 64
        count = 0
        for row in rows:
            fields = {k: getattr(row, k) for k in ("created_at", "actor", "action", "resource", "previous_hash")}
            expected = hmac.new(self.audit_key, canonical(fields), hashlib.sha256).hexdigest()
            if row.previous_hash != previous or not hmac.compare_digest(expected, row.hash):
                return {"valid": False, "checked": count, "failed_at": row.id}
            count += 1
            previous = row.hash
        return {"valid": True, "checked": count, "head": previous, "limitation": "Local chain verification cannot detect removal of its entire trailing history without an external trusted anchor."}


def validate_webhook(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise ValueError("Webhook must be an HTTPS URL without credentials or fragment")
    if parsed.port not in (None, 443):
        raise ValueError("Only HTTPS port 443 is supported")
    addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError("Webhook destinations must resolve only to public IP addresses")
    return parsed
