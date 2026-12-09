"""Durable webhook outbox. No automatic connector activation."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import ipaddress
import socket
import ssl
import time
from sqlalchemy import select
from .config import Settings
from .db import database, Delivery, Integration, Incident, now
from .security import Security, canonical, validate_webhook
from .services import incident_view


def deliver(url, payload, secret):
    parsed = validate_webhook(url)
    # Pin the exact validated address while preserving TLS hostname verification.
    addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(a[4][0]).is_global for a in addresses):
        raise ValueError("Unsafe destination resolution")
    address = addresses[0][4][0]
    class PinnedHTTPS(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection((address, 443), timeout=5)
            self.sock = self._context.wrap_socket(sock, server_hostname=parsed.hostname)
    body = canonical(payload)
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    connection = PinnedHTTPS(parsed.hostname, timeout=5, context=ssl.create_default_context())
    try:
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection.request("POST", path, body=body, headers={"Content-Type": "application/json", "X-Azee-Timestamp": timestamp, "X-Azee-Signature": "sha256=" + signature, "User-Agent": "Azee-DLP/0.1"})
        response = connection.getresponse()
        # Never follow redirects or retain potentially sensitive response bodies.
        if not 200 <= response.status < 300:
            raise ValueError("Webhook HTTP status " + str(response.status))
    finally:
        connection.close()


def process_once(factory, security, sender=deliver):
    with security.lock, factory() as db, db.begin():
        row = db.scalar(select(Delivery).where(Delivery.status == "pending", Delivery.next_attempt <= now()).order_by(Delivery.created_at).limit(1).with_for_update(skip_locked=True))
        if row is None:
            return False
        integration = db.get(Integration, row.integration_id)
        incident = db.get(Incident, row.incident_id)
        if not integration or not integration.enabled or not incident:
            row.status = "cancelled"
            return True
        row.attempts += 1
        try:
            secret = security.decrypt(integration.encrypted_secret, "integration:" + integration.id)["secret"]
            sender(integration.url, {"delivery_id": row.id, "type": "dlp.incident", "incident": incident_view(incident)}, secret)
            row.status, row.last_error = "delivered", ""
            integration.last_status = "delivered"
            security.audit(db, "worker", "webhook.delivered", row.id)
        except Exception:
            # No full exception text: DNS, URLs and remote bodies may expose secrets.
            row.last_error = "Delivery failed; check transport and destination configuration"
            row.status = "failed" if row.attempts >= 5 else "pending"
            row.next_attempt = (datetime.now(timezone.utc) + timedelta(seconds=min(3600, 30 * 2 ** row.attempts))).isoformat()
            integration.last_status = row.status
            security.audit(db, "worker", "webhook." + row.status, row.id)
        return True


def main():
    parser = argparse.ArgumentParser(description="Run Azee-DLP's explicitly configured integration outbox")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    settings = Settings().prepare()
    _, factory = database(settings.database_url)
    security = Security(settings.secret_key)
    while True:
        processed = process_once(factory, security)
        if args.once:
            break
        if not processed:
            time.sleep(2)


if __name__ == "__main__":
    main()
