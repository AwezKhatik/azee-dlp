"""Bounded data-only enrollment overlay for a portable executable.

The overlay is a bearer credential, not a signature or encrypted secret. Only
the server can consume the token, once. Never print or log the complete payload.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import struct
from urllib.parse import urlsplit

from .core import AgentError, validate_server, validate_ca_certificate

MAGIC = b"AZEEBND1"
MAX_PAYLOAD = 8192
FIELDS = {"version", "token", "server_url", "expires_at", "name"}


def validate_bundle(payload, *, now=None, allow_expired=False):
    if not isinstance(payload, dict) or type(payload.get("version")) is not int or payload["version"] not in {1, 2, 3}:
        raise AgentError("Enrollment package has an unsupported format")
    expected = FIELDS | ({"ca_certificate"} if payload["version"] == 2 or (payload["version"] == 3 and "ca_certificate" in payload) else set()) | ({"service_sha256"} if payload["version"] == 3 else set())
    if set(payload) != expected:
        raise AgentError("Enrollment package has an unsupported format")
    if not isinstance(payload["token"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", payload["token"]):
        raise AgentError("Enrollment package has an invalid credential")
    name = payload["name"]
    if not isinstance(name, str) or not name.strip() or len(name) > 180 or any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise AgentError("Enrollment package has an invalid endpoint name")
    server = payload["server_url"]
    if not isinstance(server, str) or len(server) > 2048 or any(char.isspace() or ord(char) < 32 for char in server):
        raise AgentError("Enrollment package has an invalid server address")
    try:
        parsed = urlsplit(server)
        if not parsed.hostname or parsed.port == 0:
            raise ValueError()
        validate_server(server)
    except (ValueError, AgentError):
        raise AgentError("Enrollment package requires an HTTPS server (HTTP loopback is development-only)") from None
    if payload["version"] == 3 and (not isinstance(payload["service_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", payload["service_sha256"])):
        raise AgentError("Enrollment package has an invalid service digest")
    if "ca_certificate" in payload:
        if parsed.scheme != "https":
            raise AgentError("Enrollment CA certificate requires HTTPS")
        validate_ca_certificate(payload["ca_certificate"])
    try:
        if not isinstance(payload["expires_at"], str) or len(payload["expires_at"]) > 40:
            raise ValueError()
        expiry = datetime.fromisoformat(payload["expires_at"].replace("Z", "+00:00"))
        if expiry.tzinfo is None or expiry.utcoffset() != timedelta(0):
            raise ValueError()
    except (TypeError, ValueError):
        raise AgentError("Enrollment package expiry must be a UTC timestamp") from None
    current = now or datetime.now(timezone.utc)
    if expiry > current + timedelta(days=1, seconds=60):
        raise AgentError("Enrollment package expiry exceeds the one-day limit")
    if not allow_expired and expiry <= current:
        raise AgentError("Enrollment package expired; download a new one from your administrator")
    return dict(payload)


def encode_bundle(payload, *, now=None):
    validated = validate_bundle(payload, now=now)
    raw = json.dumps(validated, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_PAYLOAD:
        raise AgentError("Enrollment package exceeds its size limit")
    return raw + struct.pack(">I", len(raw)) + MAGIC


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def read_bundle(path: Path, *, now=None, allow_expired=False):
    try:
        with Path(path).open("rb") as stream:
            stream.seek(0, 2)
            size = stream.tell()
            if size < 12:
                raise AgentError("This executable has no enrollment package; download one from Endpoints")
            stream.seek(-12, 2)
            footer = stream.read(12)
            if footer[4:] != MAGIC:
                raise AgentError("This executable has no enrollment package; download one from Endpoints")
            length = struct.unpack(">I", footer[:4])[0]
            if not 1 <= length <= MAX_PAYLOAD or length > size - 12:
                raise AgentError("Enrollment package has an invalid size")
            stream.seek(-(length + 12), 2)
            payload = json.loads(stream.read(length).decode("utf-8"), object_pairs_hook=_unique_fields)
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise AgentError("Enrollment package could not be read safely") from None
    return validate_bundle(payload, now=now, allow_expired=allow_expired)


def bundle_summary(payload):
    """Return only approved non-credential fields for diagnostics."""
    return {"server_url": payload["server_url"], "name": payload["name"], "expires_at": payload["expires_at"], "version": payload["version"]}
