from __future__ import annotations

import getpass
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
import urllib.error
import urllib.parse
import urllib.request
import uuid

from cryptography.fernet import Fernet
from cryptography import x509

VERSION = "0.1.0"
CAPABILITIES = ["authorized_folder_watch", "discovery", "controlled_copy"]


def local_ocr_status():
    """Return only endpoint-local configuration flags, not paths or model content."""
    try:
        from azee_ocr import availability
        state = availability()
        enabled = state.get("enabled") is True
        configured = state.get("configured") is True
        return {"enabled": enabled, "configured": configured,
                "status": "configured" if enabled and configured else "disabled" if not enabled else "unavailable"}
    except ImportError:
        return {"enabled": False, "configured": False, "status": "client_unavailable"}
    except Exception:
        return {"enabled": False, "configured": False, "status": "unavailable"}


def capabilities():
    state = local_ocr_status()
    return CAPABILITIES + (["local_document_ocr"] if state["enabled"] and state["configured"] else [])
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TEXT_BYTES = 1024 * 1024
TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".log", ".yaml", ".yml", ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".cs", ".cpp", ".h", ".sql", ".ini", ".conf", ".env", ".sh", ".ps1", ".properties"}


class AgentError(Exception):
    pass


class AgentExtractionError(AgentError):
    """Allowlisted failure reason; raw OCR exceptions never enter events or the UI."""
    MESSAGES = {
        "ocr_disabled": "Image OCR is disabled for this Windows account. Use the agent + OCR download and its Start-Azee-DLP launcher to set up OCR and restart the agent.",
        "ocr_runtime_unavailable": "The endpoint OCR runtime or models are unavailable. Use the agent + OCR download and its Start-Azee-DLP launcher under this Windows account.",
        "ocr_client_unavailable": "The document OCR client is unavailable. Download the current Windows connector.",
        "unsupported_format": "File type identification unavailable or unsupported; full inspection is unavailable.",
        "ocr_timeout": "OCR reached the inspection deadline.",
        "ocr_resource_limit": "OCR exceeded the worker memory limit.",
        "ocr_input_limit": "The file exceeds the OCR input limit or is empty.",
        "ocr_worker_busy": "The OCR worker could not accept the request in time.",
        "extraction_failed": "Content extraction failed; full inspection is unavailable.",
    }

    def __init__(self, code):
        self.code = code if code in self.MESSAGES else "extraction_failed"
        super().__init__(self.MESSAGES[self.code])


def ocr_failure_code(error):
    # Only exact messages emitted by the reviewed local adapter qualify. Unknown
    # exception text can include user content and is never used as a diagnostic.
    message = str(error)
    if message == "Local OCR is disabled or unavailable":
        status = local_ocr_status()["status"]
        return {"disabled": "ocr_disabled", "client_unavailable": "ocr_client_unavailable"}.get(status, "ocr_runtime_unavailable")
    if message == "Local OCR runtime configuration is invalid":
        return "ocr_runtime_unavailable"
    code = getattr(error, "code", None)
    return code if isinstance(code, str) and code in AgentExtractionError.MESSAGES else "extraction_failed"


CONNECTION_MESSAGES = {
    "dns_failed": "The server name could not be resolved. Check the HTTPS server address and this computer's DNS/network connection.",
    "connection_refused": "The server refused the connection. Check that the HTTPS service is running and its configured port is reachable through the server firewall.",
    "connection_timeout": "The server connection timed out. Check the HTTPS address, network route and firewall. Monitoring has not started.",
    "certificate_untrusted": "The server certificate could not be verified. Download a new agent with the administrator's approved CA certificate, or use a certificate trusted by this computer. Certificate checks remain enabled.",
    "tls_failed": "A secure TLS connection could not be established. Check the server's HTTPS port, certificate and TLS configuration.",
    "enrollment_rejected": "The server rejected the enrollment token: it may be expired, invalid or already used. Generate a fresh agent download from Endpoints.",
    "device_unauthorized": "The server rejected this enrolled device credential. Ask the administrator to check whether the endpoint was revoked; do not repeatedly enroll with a used token.",
    "server_rejected": "The server rejected the request. Ask the administrator to check the server's agent API configuration and access controls.",
    "server_unreachable": "The server could not be reached. Check the HTTPS address, network connection and server firewall.",
    "response_invalid": "The server returned an invalid or oversized agent API response. Check that the address points to Azee-DLP rather than another service.",
    "redirect_rejected": "The server redirected the agent API request. Use the final HTTPS Azee-DLP address; redirects are not followed.",
    "enrollment_state_not_saved": "The server accepted enrollment, but Windows could not save the private agent configuration. Monitoring has not started. Fix this account's file permissions, then ask the administrator to revoke that endpoint and issue a fresh download.",
    "configuration_failed": "The local agent configuration could not be opened or saved. Check this Windows account's private configuration permissions. Monitoring has not started.",
}


class AgentConnectionError(AgentError):
    """Approved diagnostic codes; never include remote bodies or exception text."""
    def __init__(self, code):
        self.code = code if code in CONNECTION_MESSAGES else "server_unreachable"
        super().__init__(CONNECTION_MESSAGES[self.code])


def validate_ca_certificate(certificate):
    if not isinstance(certificate, str) or not certificate or len(certificate.encode("utf-8")) > 4096:
        raise AgentError("Enrollment CA certificate is invalid")
    if (certificate.count("-----BEGIN CERTIFICATE-----") != 1
            or certificate.count("-----END CERTIFICATE-----") != 1
            or "PRIVATE KEY" in certificate
            or not certificate.strip().startswith("-----BEGIN CERTIFICATE-----")
            or not certificate.strip().endswith("-----END CERTIFICATE-----")):
        raise AgentError("Enrollment CA certificate is invalid")
    try:
        parsed = x509.load_pem_x509_certificate(certificate.encode("ascii"))
        if not parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError()
        ssl.create_default_context(cadata=certificate)
    except (ValueError, UnicodeError, ssl.SSLError, x509.ExtensionNotFound):
        raise AgentError("Enrollment CA certificate is invalid") from None
    return certificate


def connection_failure_message(error, server=""):
    """UI-safe text: ignore arbitrary exception strings, including remote data."""
    code = error.code if isinstance(error, AgentConnectionError) else "configuration_failed"
    if isinstance(error, AgentError) and str(error) == "Enrollment package expired; download a new one from your administrator":
        code = "enrollment_rejected"
    message = CONNECTION_MESSAGES[code]
    try:
        loopback = urllib.parse.urlsplit(server).hostname in {"localhost", "127.0.0.1", "::1"}
    except ValueError:
        loopback = False
    if loopback and code in {"server_unreachable", "connection_refused", "connection_timeout"}:
        message += " This download uses a loopback address, which works only on the server computer. For another computer, obtain a new download with a reachable HTTPS server address."
    return message


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def reject_links(path: Path):
    """Reject links/reparse points on every existing ancestor, before resolving."""
    path = Path(os.path.abspath(path))
    for node in [*reversed(path.parents), path]:
        try:
            info = node.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise AgentError("Symbolic links and Windows reparse points are outside the authorized scope")
    return path


def private(path: Path, directory=False):
    if os.name == "nt":
        account = subprocess.run(["whoami"], check=True, capture_output=True, text=True).stdout.strip()
        grant = f"{account}:(OI)(CI)F" if directory else f"{account}:F"
        result = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant], capture_output=True)
        if result.returncode:
            raise AgentError("Unable to set private Windows ACL; configuration was not accepted")
    else:
        path.chmod(0o700 if directory else 0o600)


def write_private(path: Path, data: bytes):
    reject_links(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    private(path.parent, directory=True)
    fd, name = tempfile.mkstemp(prefix=".azee-", dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            private(tmp)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def validate_server(server):
    url = urllib.parse.urlsplit(server)
    if url.username or url.password or url.query or url.fragment or url.path not in ("", "/", "/api", "/api/"):
        raise AgentError("Server must be an HTTPS origin or origin/api without credentials")
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}):
        raise AgentError("HTTPS is required except for local development on loopback")
    return server.rstrip("/").removesuffix("/api") + "/api"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise AgentConnectionError("redirect_rejected")


class API:
    def __init__(self, server, token=None, ca_certificate=None):
        self.server = validate_server(server)
        self.token = token
        if ca_certificate is not None:
            if urllib.parse.urlsplit(self.server).scheme != "https":
                raise AgentError("An enrollment CA certificate requires HTTPS")
            context = ssl.create_default_context()
            context.load_verify_locations(cadata=validate_ca_certificate(ca_certificate))
            self.opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))
        else:
            self.opener = urllib.request.build_opener(NoRedirect)

    def call(self, path, payload=None):
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(self.server + path, data=json.dumps(payload).encode() if payload is not None else None, headers=headers)
        try:
            with self.opener.open(request, timeout=15) as response:
                data = response.read(4 * 1024 * 1024 + 1)
                if len(data) > 4 * 1024 * 1024:
                    raise AgentConnectionError("response_invalid")
                result = json.loads(data)
                if not isinstance(result, dict):
                    raise AgentConnectionError("response_invalid")
                return result
        except urllib.error.HTTPError as exc:
            code = ("enrollment_rejected" if path == "/agent/enroll" else "device_unauthorized") if exc.code == 401 else "server_rejected"
            exc.close()
            raise AgentConnectionError(code) from None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            if isinstance(reason, ssl.SSLCertVerificationError):
                code = "certificate_untrusted"
            elif isinstance(reason, ssl.SSLError):
                code = "tls_failed"
            elif isinstance(reason, socket.gaierror):
                code = "dns_failed"
            elif isinstance(reason, TimeoutError):
                code = "connection_timeout"
            elif isinstance(reason, ConnectionRefusedError) or getattr(reason, "errno", None) in {errno.ECONNREFUSED, 10061} or getattr(reason, "winerror", None) == 10061:
                code = "connection_refused"
            elif isinstance(reason, ValueError):
                code = "response_invalid"
            else:
                code = "server_unreachable"
            raise AgentConnectionError(code) from None


def authorized(path: Path, roots: list[str]):
    path = reject_links(path)
    if not any(path.is_relative_to(reject_links(Path(root))) for root in roots):
        raise AgentError("Source is outside the explicitly authorized roots")
    return path


def read_file(path: Path, roots: list[str], max_bytes=MAX_FILE_BYTES):
    path = authorized(path, roots)
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > max_bytes:
        raise AgentError("Inspection requires a regular file within the configured size limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise AgentError("File changed during inspection")
        data = stream.read(max_bytes + 1)
        after = os.fstat(stream.fileno())
    authorized(path, roots)
    if len(data) > max_bytes or (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns):
        raise AgentError("File changed during inspection or exceeded the size limit")
    return data


def extract(data: bytes, filename: str, metadata=None):
    try:
        from azee_ocr.file_identification import identify_file
    except ImportError:
        raise AgentExtractionError('ocr_client_unavailable') from None
    identity = identify_file(data, filename)
    if not identity['supported']:
        raise AgentExtractionError("unsupported_format")
    extension = identity['extension']
    routed_filename = Path(filename).stem + extension
    try:
        if extension in {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".gif", ".tif", ".tiff", ".pdf", ".docx", ".pptx"}:
            try:
                from azee_ocr import extract_document, OCRError
                from azee_ocr.report import report_for_event
            except ImportError:
                raise AgentExtractionError("ocr_client_unavailable") from None
            else:
                try:
                    report = extract_document(data, routed_filename)
                except OCRError as error:
                    raise AgentExtractionError(ocr_failure_code(error)) from None
                text, summary = report_for_event(report)
                if len(text.encode()) > MAX_TEXT_BYTES:
                    raise AgentError("Extracted content exceeds inspection limit")
                if metadata is not None:
                    metadata.update(summary)
                elif report["inspection_status"] != "inspected":
                    raise AgentError("Document inspection is incomplete")
                return text
        if extension in TEXT_EXTENSIONS or Path(filename).name == ".env":
            text = data.decode("utf-8-sig")
            if "\x00" in text:
                raise AgentError("Binary content cannot be inspected as text")
        else:
            raise AgentExtractionError("unsupported_format")
    except AgentError:
        raise
    except Exception:
        raise AgentError("Content extraction failed; transfer denied") from None
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise AgentError("Extracted content exceeds the 1 MiB inspection limit")
    return text


class Agent:
    def __init__(self, config_path: Path):
        self.path = reject_links(config_path)
        self.config = json.loads(self.path.read_text(encoding="utf-8"))
        self.api = API(self.config["server"], self.config["token"], self.config.get("ca_certificate"))
        self._synced_policy_version = None
        self.cipher = Fernet(self.config["spool_key"].encode())
        self.spool = self.path.parent / "spool"
        reject_links(self.spool)
        self.spool.mkdir(exist_ok=True)
        private(self.spool, directory=True)

    def save(self):
        write_private(self.path, json.dumps(self.config, indent=2).encode())

    def _sync_policies(self):
        policies = self.api.call("/agent/policies")
        version = policies.get("version")
        if type(version) is not int or version < 0 or not isinstance(policies.get("policies"), list):
            raise AgentConnectionError("response_invalid")
        # Cached policies are encrypted and informational; online server remains authoritative.
        previous = self.config.copy()
        try:
            write_private(self.path.parent / "policies.enc", self.cipher.encrypt(json.dumps(policies).encode()))
            self.config["policy_version"] = version
            self.save()
        except (AgentError, OSError):
            self.config = previous
            raise AgentError("Policy cache could not be saved; synchronization was not acknowledged") from None
        self._synced_policy_version = version
        return version

    def _send_heartbeat(self, version):
        result = self.api.call("/agent/heartbeat", {"policy_version": version, "capabilities": capabilities()})
        current = result.get("policy_version")
        if type(current) is not int or current < 0:
            raise AgentConnectionError("response_invalid")
        return result

    def heartbeat(self):
        version = self._synced_policy_version
        if version is None:
            version = self._sync_policies()
            result = self._send_heartbeat(version)
        else:
            result = self._send_heartbeat(version)
            if result["policy_version"] != version:
                version = self._sync_policies()
                result = self._send_heartbeat(version)
        current = result["policy_version"]
        result["cached_policy_version"] = version
        result["policy_sync_status"] = "current" if current == version else "outdated"
        if self.device_management_enabled():
            try:
                from .device_policy import validate_policy
                desired = validate_policy(self.api.call("/agent/device-policy"))
                self.managed_inventory_enabled = desired["inventory_enabled"]
            except (AgentError, OSError, ValueError):
                result["device_policy_status"] = "sync_failed"
        if self.device_management_enabled() or self.device_inventory_enabled():
            # Reconcile after startup/reconnect. Hardware snapshots are opt-in and
            # independent of file observation; failures never claim protection.
            try:
                self.report_devices()
            except (AgentError, OSError, ValueError):
                result["device_inventory_status"] = "report_failed"
        return result

    def report_devices(self):
        from .devices import inventory, control_status
        snapshot = inventory(enabled=True) if self.device_inventory_enabled() else {
            "status": "disabled", "devices": [], "controls": {"usb_write": "unconfigured", "wpd_write": "unconfigured", "source": "none"},
            "error_code": "", "truncated": False}
        if not self.device_inventory_enabled():
            snapshot = {"status": "disabled", "devices": [], "controls": {"usb_write": "unconfigured", "wpd_write": "unconfigured", "source": "none"}, "error_code": "", "truncated": False}
            if self.device_management_enabled():
                snapshot["controls"] = control_status()
        return self.api.call("/agent/devices", snapshot)

    def device_inventory_enabled(self):
        # Consent is separate from heartbeat-owned configuration so a running
        # watcher cannot overwrite an opt-out made in a second process.
        try:
            if self.device_management_enabled():
                return getattr(self, "managed_inventory_enabled", False)
            consent = reject_links(self.path.parent / "device-inventory.json")
            return json.loads(consent.read_text(encoding="utf-8")).get("enabled") is True
        except (OSError, ValueError, AgentError):
            return False

    def set_device_inventory(self, enabled):
        write_private(self.path.parent / "device-inventory.json", json.dumps({"enabled": enabled is True}).encode())

    def device_management_enabled(self):
        try:
            path = reject_links(self.path.parent / "device-management.json")
            return json.loads(path.read_text(encoding="utf-8")).get("enabled") is True
        except (OSError, ValueError, AgentError):
            return False

    def set_device_management(self, enabled):
        write_private(self.path.parent / "device-management.json", json.dumps({"enabled": enabled is True}).encode())

    def file_labels_enabled(self):
        try:
            path = reject_links(self.path.parent / 'file-labels.json')
            return json.loads(path.read_text()).get('enabled') is True
        except (OSError, ValueError, AgentError):
            return False

    def set_file_labels(self, enabled):
        write_private(self.path.parent / 'file-labels.json', json.dumps({'enabled': enabled is True}).encode())

    def refresh_connection(self, ca_certificate=None):
        """Verify a same-origin CA update before persisting it; never reenroll."""
        candidate = API(self.config["server"], self.config["token"], ca_certificate)
        result = candidate.call("/agent/heartbeat", {"policy_version": self.config.get("policy_version", 0), "capabilities": capabilities()})
        policies = candidate.call("/agent/policies")
        updated = dict(self.config, policy_version=policies["version"])
        if ca_certificate is not None:
            updated["ca_certificate"] = ca_certificate
        else:
            updated.pop("ca_certificate", None)
        write_private(self.path.parent / "policies.enc", self.cipher.encrypt(json.dumps(policies).encode()))
        write_private(self.path, json.dumps(updated, indent=2).encode())
        self.config, self.api = updated, candidate
        return result

    def event(self, source: Path, channel, operation, destination=""):
        if Path(os.path.abspath(source)).is_relative_to(self.path.parent):
            raise AgentError("Agent private state is excluded from inspection")
        data = read_file(source, self.config["roots"], self.config.get("max_file_bytes", MAX_FILE_BYTES))
        extraction = {}
        try:
            text = extract(data, source.name, metadata=extraction)
        except AgentError as error:
            text = ""
            code = error.code if isinstance(error, AgentExtractionError) else "extraction_failed"
            extraction = {"method": "mixed", "engine": "EasyOCR", "inspection_status": "failed", "file_type": "unknown", "coverage": {}, "segments": [], "failures": [{"code": code, "source": {}}]}
        event = {"client_event_id": str(uuid.uuid4()), "occurred_at": utcnow(), "channel": channel,
                 "operation": operation, "filename": source.name, "file_path": str(source.absolute()),
                 "file_sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data), "text": text,
                 "destination": destination, "username": getpass.getuser(), "application": "azee-agent",
                 "process_id": os.getpid(), "groups": [], "enforcement": "observed", "is_demo": False,
                 "extraction": extraction or None}
        if self.file_labels_enabled():
            from .file_labels import read_label, LabelError
            try:
                label = read_label(self, source, event['file_sha256'])
                event['classification_label_status'] = label['status']
                if label['status'] == 'valid':
                    event['classification_label_ids'] = label['claim']['label_ids']
                    event['classification_level'] = label['claim']['level']
            except (LabelError, OSError, ValueError):
                event['classification_label_status'] = 'unavailable'
        return data, event

    def submit(self, event):
        # Queue before attempting delivery; event ID makes crash/retry delivery idempotent.
        pending = self.spool / (event["client_event_id"] + ".enc")
        write_private(pending, self.cipher.encrypt(json.dumps(event).encode()))
        try:
            result = self.api.call("/agent/events", event)
        except AgentError:
            return {"queued": True}
        pending.unlink()
        return result

    def flush(self, limit=None):
        delivered = 0
        for path in sorted(self.spool.glob("*.enc")):
            if limit is not None and delivered >= limit:
                break
            reject_links(path)
            event = json.loads(self.cipher.decrypt(path.read_bytes()))
            self.api.call("/agent/events", event)
            path.unlink()
            delivered += 1
        return delivered

    def observe(self, path, channel="file_watch", operation="modified"):
        _, event = self.event(Path(path), channel, operation)
        result = self.submit(event)
        if self.file_labels_enabled() and not result.get('queued') and result.get('inspection_complete') is True:
            from .file_labels import write_label, LabelError
            level = ('restricted' if result.get('severity') == 'critical' else 'confidential' if result.get('severity') == 'high' else 'internal') if result.get('findings') else 'public'
            try:
                result['persistent_label'] = write_label(self, path, level, source='automatic')
            except (LabelError, OSError, ValueError):
                result['persistent_label'] = {'status': 'unavailable'}
        return result

    def inspect_buffer(self, data, filename='supplied-buffer.txt', destination='', authorize=False):
        """Explicit integration input, not a hook into arbitrary process memory."""
        if authorize is not True:
            raise AgentError('Explicit authorization is required to send supplied buffer content')
        if not isinstance(data, bytes) or len(data) > MAX_TEXT_BYTES:
            raise AgentError('Supplied buffer exceeds the 1 MiB inspection limit')
        try:
            text = data.decode('utf-8-sig')
        except UnicodeError:
            raise AgentError('Buffer adapter accepts UTF-8 text only') from None
        if '\x00' in text or not 1 <= len(filename) <= 500:
            raise AgentError('Invalid supplied text buffer or source name')
        event = {'client_event_id': str(uuid.uuid4()), 'occurred_at': utcnow(), 'channel': 'managed_transfer',
                 'operation': 'inspect_buffer', 'filename': Path(filename).name, 'file_sha256': hashlib.sha256(data).hexdigest(),
                 'file_size': len(data), 'text': text, 'destination': destination, 'application': 'azee-buffer-adapter',
                 'username': getpass.getuser(), 'process_id': os.getpid(), 'groups': [], 'enforcement': 'observed'}
        decision = self.api.call('/agent/evaluate', event)
        if decision.get('action') not in {'allow', 'audit', 'warn', 'block'}:
            raise AgentError('Invalid buffer inspection decision; the caller must not proceed')
        return decision

    def controlled_copy(self, source, destination, acknowledge_warning=False):
        source, destination = Path(source), reject_links(Path(destination))
        if destination.exists() or not destination.parent.is_dir():
            raise AgentError("Destination must not exist and its parent must already exist")
        data, event = self.event(source, "managed_transfer", "copy", str(destination))
        try:
            decision = self.api.call("/agent/evaluate", event)
        except AgentError:
            event["enforcement"] = "failed"
            self.submit(event)
            raise AgentError("No authoritative decision available; transfer denied") from None
        action = decision.get("action")
        receipt = decision.pop("decision_receipt", None)
        if isinstance(receipt, str):
            event["decision_receipt"] = receipt
        if (event.get("extraction") or {}).get("inspection_status", "inspected") != "inspected":
            if decision.get("inspection_complete") is not False or action not in {"block", "warn"}:
                event["enforcement"] = "failed"
                self.submit(event)
                raise AgentError("Incomplete inspection has no authoritative failure decision; transfer denied")
        if action not in {"allow", "audit", "warn", "block"}:
            event["enforcement"] = "failed"
            self.submit(event)
            raise AgentError("Invalid policy decision; transfer denied")
        if action == "block" or (action == "warn" and not acknowledge_warning):
            event["enforcement"] = "blocked"
            self.submit(event)
            return {"copied": False, "decision": decision, "warning_acknowledgement_required": action == "warn"}
        # Never reread the source: these are exactly the bytes fingerprinted and inspected.
        reject_links(destination.parent)
        fd, temporary_name = tempfile.mkstemp(prefix=".azee-transfer-", dir=destination.parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "wb") as stream:
                private(temporary)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            reject_links(destination)
            os.link(temporary, destination)  # atomic publication, fails if destination exists
        except Exception:
            event["enforcement"] = "failed"
            self.submit(event)
            raise AgentError("Destination write failed; transfer was not completed") from None
        finally:
            temporary.unlink(missing_ok=True)
        event["enforcement"] = "warned" if action == "warn" else "allowed"
        reporting = self.submit(event)
        result = {"copied": True, "decision": decision, "reporting_queued": bool(reporting.get("queued"))}
        if self.file_labels_enabled():
            from .file_labels import read_label, write_label, LabelError
            try:
                tag = read_label(self, source, event['file_sha256'])
                if tag['status'] == 'valid':
                    claim = tag['claim']
                    result['label_inheritance'] = write_label(self, destination, claim['level'], claim['label_ids'], 'inherited', [event['file_sha256']])
            except (LabelError, OSError, ValueError, AgentError):
                result['label_inheritance'] = {'status': 'unavailable', 'detail': 'Tagging requires a supported filesystem and an authorized destination'}
        return result


def enroll(config_path, server, token, roots, name=None, max_file_bytes=MAX_FILE_BYTES, ca_certificate=None):
    config_path = reject_links(Path(config_path))
    if config_path.exists():
        raise AgentError("Configuration already exists; select a new protected configuration location")
    if not roots:
        raise AgentError("At least one explicitly authorized root is required")
    checked = []
    for root in roots:
        path = reject_links(Path(root))
        if not path.is_dir():
            raise AgentError("Each authorized root must be an existing directory")
        checked.append(str(path))
    if max_file_bytes < 1 or max_file_bytes > MAX_FILE_BYTES:
        raise AgentError("Maximum inspection size must be between 1 byte and 16 MiB")
    result = API(server, ca_certificate=ca_certificate).call("/agent/enroll", {"token": token, "name": name or socket.gethostname(),
        "platform": platform.system(), "username": getpass.getuser(), "agent_version": VERSION, "capabilities": capabilities()})
    if (not isinstance(result.get("token"), str) or not result["token"]
            or not isinstance(result.get("endpoint_id"), str) or not result["endpoint_id"]
            or type(result.get("policy_version")) is not int):
        raise AgentConnectionError("response_invalid")
    config = {"server": validate_server(server), "token": result["token"], "endpoint_id": result["endpoint_id"],
        "policy_version": result["policy_version"], "roots": checked, "max_file_bytes": max_file_bytes,
        "spool_key": Fernet.generate_key().decode()}
    if ca_certificate is not None:
        config["ca_certificate"] = ca_certificate
    try:
        write_private(config_path, json.dumps(config, indent=2).encode())
    except (AgentError, OSError):
        raise AgentConnectionError("enrollment_state_not_saved") from None
    return result["endpoint_id"]


def iter_files(roots):
    for root in roots:
        for directory, folders, files in os.walk(reject_links(Path(root)), followlinks=False):
            safe = []
            for folder in folders:
                try:
                    reject_links(Path(directory) / folder)
                    safe.append(folder)
                except AgentError:
                    pass
            folders[:] = safe
            for filename in files:
                path = Path(directory) / filename
                try:
                    authorized(path, roots)
                    yield path
                except AgentError:
                    continue
