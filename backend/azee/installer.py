"""Personalize an existing Windows binary; never execute a build on a request."""
import json
import ipaddress
import re
import socket
import struct
import hashlib
import io
import os
import queue
import stat
import threading
import zipfile
import anyio
from starlette.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool
from dataclasses import dataclass
from functools import lru_cache
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

MAGIC = b"AZEEBND1"
MAX_PAYLOAD = 8192


def is_loopback_origin(value):
    host = (urlsplit(value).hostname or "").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
        mapped = getattr(address, "ipv4_mapped", None)
        return address.is_loopback or address.is_unspecified or bool(mapped and (mapped.is_loopback or mapped.is_unspecified))
    except ValueError:
        # Browsers and socket stacks also accept shortened/integer IPv4 forms.
        if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", host):
            try:
                address = ipaddress.ip_address(socket.inet_aton(host))
                return address.is_loopback or address.is_unspecified
            except OSError:
                pass
        return False


def configured_ca(settings, origin):
    if not settings.agent_ca_certificate or not settings.agent_server_url or server_origin(settings.agent_server_url) != origin:
        return ""
    try:
        if urlsplit(origin).scheme != "https":
            raise ValueError()
        path = Path(settings.agent_ca_certificate)
        if not path.is_file() or not 1 <= path.stat().st_size <= 4096:
            raise ValueError()
        with path.open("rb") as stream:
            data = stream.read(4097)
        if not 1 <= len(data) <= 4096 or data.count(b"-----BEGIN CERTIFICATE-----") != 1 or b"PRIVATE KEY" in data:
            raise ValueError()
        certificate = x509.load_pem_x509_certificate(data)
        if (not certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                or certificate.not_valid_before_utc > datetime.now(timezone.utc)
                or certificate.not_valid_after_utc <= datetime.now(timezone.utc)):
            raise ValueError()
        pem = certificate.public_bytes(Encoding.PEM)
        if data.strip() != pem.strip():
            raise ValueError()
        return pem.decode("ascii")
    except (OSError, ValueError, x509.ExtensionNotFound):
        raise ValueError("Configured agent CA certificate is unavailable or invalid") from None


def server_origin(value):
    try:
        url = urlsplit(value)
        port = url.port
        if (not url.hostname or port == 0 or url.username is not None or url.password is not None
                or url.query or url.fragment or url.path not in ("", "/", "/api", "/api/")
                or any(ord(c) < 33 for c in value)
                or (url.scheme != "https" and not (url.scheme == "http" and url.hostname in {"localhost", "127.0.0.1", "::1"}))):
            raise ValueError()
    except ValueError:
        raise ValueError("Use a reachable HTTPS server URL; HTTP is allowed only for this computer's loopback address") from None
    return value.rstrip("/").removesuffix("/api")


def template_path(configured):
    path = Path(configured)
    try:
        if not path.is_file() or not 1024 <= path.stat().st_size <= 200 * 1024 * 1024:
            return None
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                return None
            stream.seek(-len(MAGIC), 2)
            if stream.read() == MAGIC:
                return None  # Never redistribute an already-personalized binary.
    except OSError:
        return None
    return path


def trailer(token, server_url, expires_at, name, ca_certificate="", service_sha256=""):
    body = {"version": 2 if ca_certificate else 1, "token": token, "server_url": server_origin(server_url), "expires_at": expires_at, "name": name}
    if ca_certificate:
        body["ca_certificate"] = ca_certificate
    if service_sha256:
        if not re.fullmatch(r"[a-f0-9]{64}", service_sha256):
            raise ValueError("Invalid service artifact digest")
        body.update(version=3, service_sha256=service_sha256)
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("Enrollment package exceeds size limit")
    return payload + struct.pack(">I", len(payload)) + MAGIC


def stream_bundle(path, payload):
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            yield chunk
    yield payload


@dataclass(frozen=True)
class OCRPackage:
    path: Path
    size: int
    modified_ns: int
    sha256: str
    setup_sha256: str


@dataclass(frozen=True)
class ServicePackage:
    path: Path
    size: int
    modified_ns: int
    sha256: str


def service_package(configured, expected_sha256=""):
    """Validate a reviewed server-local service artifact without executing it."""
    try:
        path = _safe_package_path(configured)
        if template_path(path) is None:
            return None
        info = path.stat()
        if expected_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
            return None
        with path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if expected_sha256 and digest != expected_sha256.lower():
            return None
        return ServicePackage(path, info.st_size, info.st_mtime_ns, digest)
    except (OSError, ValueError):
        return None


def setup_assets():
    """Freeze bounded install scripts before issuing a personalized download."""
    assets = Path(__file__).resolve().parents[2] / "agent" / "windows_bundle"
    try:
        scripts = {}
        for name in ("Setup-Azee-DLP.ps1", "Setup-Azee-DLP.cmd"):
            path = _safe_package_path(assets / name)
            if not path.is_file() or not 1 <= path.stat().st_size <= 128 * 1024:
                return None
            scripts[name] = path.read_bytes()
        source = scripts["Setup-Azee-DLP.ps1"].decode("utf-8")
        if "__SERVICE_SHA256__" not in source or "__AGENT_SHA256__" not in source:
            return None
        return scripts
    except (OSError, ValueError, UnicodeError):
        return None


def _safe_package_path(path):
    path = Path(os.path.abspath(path))
    for node in (path, *path.parents):
        info = node.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("OCR package paths cannot use links")
    return path


@lru_cache(maxsize=4)
def _checked_ocr_package(path_text, size, modified_ns, expected_sha256):
    path = Path(path_text)
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    hexdigest = digest.hexdigest()
    if expected_sha256 and hexdigest != expected_sha256.lower():
        raise ValueError("OCR package checksum does not match its configured digest")
    required = {"Setup-Endpoint-OCR.ps1", "Install-Azee-OCR.ps1", "Azee-OCR-runtime/manifest.json",
                "Azee-OCR-runtime/python/python.exe", "Azee-OCR-runtime/worker/worker.py",
                "Azee-OCR-runtime/worker/health_probe.py"}
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        if not 1 <= len(entries) <= 50000:
            raise ValueError("OCR package file budget exceeded")
        names = set()
        total = 0
        for entry in entries:
            name = entry.filename
            if (not name or entry.orig_filename != name or name.startswith("/") or "\\" in name or ":" in name
                    or any(ord(char) < 32 for char in name)
                    or any(part in {"", ".", ".."} for part in name.rstrip("/").split("/"))
                    or name.casefold() in names or entry.flag_bits & 1
                    or stat.S_ISLNK(entry.external_attr >> 16)
                    or entry.file_size > 2 * 1024**3):
                raise ValueError("Unsafe OCR package entry")
            names.add(name.casefold())
            total += entry.file_size
        if total > 3 * 1024**3 or not required.issubset({entry.filename for entry in entries}):
            raise ValueError("OCR package is incomplete or exceeds resource limits")
        if not 1 <= archive.getinfo("Setup-Endpoint-OCR.ps1").file_size <= 64 * 1024:
            raise ValueError("OCR setup script exceeds limits")
        setup = archive.read("Setup-Endpoint-OCR.ps1")
    return OCRPackage(path, size, modified_ns, hexdigest, hashlib.sha256(setup).hexdigest())


def ocr_package(configured, expected_sha256=""):
    """Inspect a server-configured offline kit, never a browser-supplied path."""
    try:
        path = _safe_package_path(configured)
        info = path.stat()
        if not path.is_file() or not 1024 <= info.st_size <= 1024**3:
            return None
        if expected_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256):
            return None
        return _checked_ocr_package(str(path), info.st_size, info.st_mtime_ns, expected_sha256)
    except (OSError, ValueError, zipfile.BadZipFile, KeyError):
        return None


class _DownloadCancelled(Exception):
    pass


class BundleDownloadResponse(StreamingResponse):
    """Release producer/file handles on ASGI disconnect as well as normal EOF."""
    def __init__(self, bundle, **kwargs):
        self.bundle = bundle
        super().__init__(bundle, **kwargs)

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            with anyio.CancelScope(shield=True):
                await run_in_threadpool(self.bundle.close)


class _QueueWriter(io.RawIOBase):
    """Non-seekable ZIP output with bounded backpressure and cancellation."""
    def __init__(self, messages, cancelled):
        self.messages, self.cancelled, self.position = messages, cancelled, 0

    def writable(self):
        return True

    def tell(self):
        return self.position

    def write(self, data):
        for start in range(0, len(data), 64 * 1024):
            chunk = bytes(data[start:start + 64 * 1024])
            while not self.cancelled.is_set():
                try:
                    self.messages.put(chunk, timeout=.1)
                    self.position += len(chunk)
                    break
                except queue.Full:
                    continue
            else:
                raise _DownloadCancelled()
        return len(data)


def stream_ocr_bundle(path, payload, package, service, install_scripts=None):
    """Stream an outer ZIP without storing personalized files or unpacking OCR."""
    messages = queue.Queue(maxsize=8)
    cancelled = threading.Event()
    sentinel, failed = object(), object()
    assets = Path(__file__).resolve().parents[2] / "agent" / "windows_bundle"
    install_scripts = install_scripts or setup_assets()

    def put_control(message):
        while not cancelled.is_set():
            try:
                messages.put(message, timeout=.1)
                return
            except queue.Full:
                continue

    def produce():
        try:
            # Recheck identity before using the previously validated artifact.
            info = package.path.stat()
            if info.st_size != package.size or info.st_mtime_ns != package.modified_ns:
                raise ValueError("OCR package changed during download")
            service_info = service.path.stat()
            if service_info.st_size != service.size or service_info.st_mtime_ns != service.modified_ns or not install_scripts:
                raise ValueError("Device service package changed or setup scripts unavailable")
            agent_digest = hashlib.sha256()
            with path.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    if cancelled.is_set():
                        raise _DownloadCancelled()
                    agent_digest.update(chunk)
            agent_digest.update(payload)
            script = (assets / "Start-Azee-DLP.ps1").read_text(encoding="utf-8")
            script = (script.replace("__OCR_PACKAGE_SHA256__", package.sha256)
                      .replace("__OCR_SETUP_SHA256__", package.setup_sha256)
                      .replace("__AGENT_SHA256__", agent_digest.hexdigest()))
            setup = install_scripts["Setup-Azee-DLP.ps1"].decode("utf-8")
            for placeholder, value in {
                "__SERVICE_SHA256__": service.sha256,
                "__AGENT_SHA256__": agent_digest.hexdigest(),
                "__OCR_PACKAGE_SHA256__": package.sha256,
                "__OCR_SETUP_SHA256__": package.setup_sha256,
                "__START_SCRIPT_SHA256__": hashlib.sha256(script.encode("utf-8")).hexdigest(),
            }.items():
                setup = setup.replace(placeholder, value)
            if re.search(r"__[A-Z0-9_]+__", setup):
                raise ValueError("Unknown installer placeholder")
            writer = _QueueWriter(messages, cancelled)
            with zipfile.ZipFile(writer, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
                with archive.open("OCR-Runtime.zip", "w", force_zip64=True) as output, package.path.open("rb") as source:
                    while chunk := source.read(64 * 1024):
                        output.write(chunk)
                with archive.open("Azee-DLP-Connect.exe", "w", force_zip64=True) as output, path.open("rb") as source:
                    while chunk := source.read(64 * 1024):
                        output.write(chunk)
                    output.write(payload)
                archive.writestr("Start-Azee-DLP.ps1", script)
                archive.writestr("Start-Azee-DLP.cmd", (assets / "Start-Azee-DLP.cmd").read_bytes())
                service_digest = hashlib.sha256()
                with archive.open("Azee-DLP-Device-Service.exe", "w", force_zip64=True) as output, service.path.open("rb") as source:
                    while chunk := source.read(64 * 1024):
                        service_digest.update(chunk)
                        output.write(chunk)
                if service_digest.hexdigest() != service.sha256:
                    raise ValueError("Device service changed during download")
                archive.writestr("Setup-Azee-DLP.ps1", setup)
                archive.writestr("Setup-Azee-DLP.cmd", install_scripts["Setup-Azee-DLP.cmd"])
                archive.writestr("READ-ME.txt", (
                    "Azee-DLP Windows agent with included offline OCR\r\n\r\n"
                    "1. Extract ALL files into a permanent folder on the authorized Windows PC.\r\n"
                    "2. Run Setup-Azee-DLP.cmd for one-time setup; approve administrator access to install the device-policy service.\r\n"
                    "3. Wait for included OCR integrity and recognition checks. No models are downloaded.\r\n"
                    "4. In the visible agent window review the server, select authorized folders and confirm consent.\r\n"
                    "5. Keep this extracted folder in place: the local OCR configuration references it. Later use Start-Azee-DLP.cmd.\r\n\r\n"
                    "Enrollment is single use and expires at the time shown in the dashboard. This ZIP contains an enrollment credential: keep it private.\r\n"
                    "A previously revoked enrollment must be backed up/reset before new enrollment; the package never silently replaces it.\r\n"
                    "Monitoring requires explicit authorized folders and consent. One-time setup installs the device-policy service; it does not add universal browser/email interception or global certificate trust.\r\n"
                    "OCR setup errors stop before agent startup. If organization policy blocks unsigned scripts, ask IT to approve this package; do not bypass security controls.\r\n"
                    "Existing files require explicit discovery or a new file-change event after startup. Use only synthetic data when testing.\r\n"))
        except _DownloadCancelled:
            pass
        except Exception:
            put_control(failed)
        finally:
            put_control(sentinel)

    worker = threading.Thread(target=produce, name="azee-agent-ocr-download", daemon=True)
    worker.start()
    try:
        while True:
            message = messages.get()
            if message is sentinel:
                return
            if message is failed:
                raise RuntimeError("Windows agent package streaming failed") from None
            yield message
    finally:
        cancelled.set()
        worker.join(timeout=2)
