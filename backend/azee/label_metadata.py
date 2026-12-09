"""Read bounded document label *claims*. No SDK, decryption, writes or trust assertion."""
import base64
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import sysconfig
import uuid
import xml.etree.ElementTree as ET
import zipfile

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_METADATA_BYTES = 256 * 1024
MAX_PROPERTIES = 512
MAX_CLAIMS = 256
WORKER_TIMEOUT = 8
LEVELS = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
MSIP = re.compile(r"^MSIP_Label_([a-fA-F0-9-]{36})_(Enabled|Name|SiteId|Method)$", re.I)
OFFICE_PARTS = {".docx": "word/document.xml", ".xlsx": "xl/workbook.xml", ".pptx": "ppt/presentation.xml"}


def result(status, source="unknown", failures=()):
    return {"status": status, "source": source, "authoritative": False, "claims": [],
            "mapped_labels": [], "highest_level": None, "failures": [{"code": code} for code in failures]}


class MetadataError(Exception):
    def __init__(self, code):
        self.code = code


def guid(value):
    try:
        return str(uuid.UUID(str(value).strip()))
    except (ValueError, TypeError, AttributeError):
        return None


def xml_root(data):
    if len(data) > MAX_METADATA_BYTES:
        raise MetadataError("metadata_limit_exceeded")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        raise MetadataError("metadata_encoding_unsupported") from None
    # Reject DTD/entity declarations before ElementTree sees the input. UTF-16
    # metadata is explicitly unsupported rather than bypassing this UTF-8 guard.
    if "\x00" in text or re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        raise MetadataError("unsafe_xml_metadata")
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise MetadataError("metadata_xml_invalid") from None
    if sum(1 for _ in root.iter()) > 2048:
        raise MetadataError("metadata_limit_exceeded")
    return root


def office_properties(data, suffix):
    failures = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 1000:
                raise MetadataError("archive_limit_exceeded")
            names, expanded = set(), 0
            for entry in entries:
                name = entry.filename
                if (not name or name != entry.orig_filename or name.startswith("/") or "\\" in name or ":" in name
                        or any(ord(c) < 32 for c in name)
                        or any(part in ("", ".", "..") for part in name.rstrip("/").split("/"))
                        or name.casefold() in names or stat.S_ISLNK(entry.external_attr >> 16)):
                    raise MetadataError("unsafe_archive")
                names.add(name.casefold())
                if entry.flag_bits & 1:
                    raise MetadataError("encrypted_document")
                if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    raise MetadataError("archive_compression_unsupported")
                expanded += entry.file_size
                if entry.file_size > 64 * 1024 * 1024 or expanded > 128 * 1024 * 1024:
                    raise MetadataError("archive_limit_exceeded")
            if "[Content_Types].xml" not in archive.namelist() or OFFICE_PARTS[suffix] not in archive.namelist():
                raise MetadataError("file_type_mismatch")
            # New coauthoring/encrypted Office label stores need their own parser
            # or the vendor SDK. Never report that coverage as a clean inspection.
            if any(name.endswith("labelinfo.xml") for name in names):
                failures.append("office_labelinfo_not_inspected")
            if "docProps/custom.xml" not in archive.namelist():
                return [], failures
            entry = archive.getinfo("docProps/custom.xml")
            if entry.file_size > MAX_METADATA_BYTES:
                raise MetadataError("metadata_limit_exceeded")
            root = xml_root(archive.read(entry))
            properties = []
            for node in root:
                if node.tag.rsplit("}", 1)[-1] != "property":
                    continue
                name = node.attrib.get("name", "")
                # Custom property values should be one typed leaf. Compound or
                # unexpected representations are explicitly incomplete coverage.
                children = list(node)
                if len(children) != 1 or list(children[0]):
                    failures.append("metadata_value_unsupported")
                    continue
                properties.append((name, children[0].text or ""))
            if len(properties) > MAX_PROPERTIES:
                raise MetadataError("metadata_limit_exceeded")
            return properties, failures
    except (zipfile.BadZipFile, EOFError, RuntimeError, NotImplementedError):
        raise MetadataError("archive_invalid") from None


def pdf_properties(data):
    from pypdf import PdfReader
    try:
        reader = PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise MetadataError("encrypted_document")
        properties, failures = [], []
        metadata = reader.metadata
        if metadata:
            if len(metadata) > MAX_PROPERTIES:
                raise MetadataError("metadata_limit_exceeded")
            for name, value in metadata.items():
                if isinstance(value, str):
                    properties.append((str(name).removeprefix("/"), value))
        # XMP is parsed as bounded XML, without following references or opening
        # external files. The worker's memory limit also bounds decompression.
        root_object = reader.trailer["/Root"]
        xmp = root_object.get("/Metadata")
        if xmp is not None:
            xmp = xmp.get_object()
            tree = xml_root(xmp.get_data())
            for node in tree.iter():
                for name, value in node.attrib.items():
                    properties.append((name.rsplit("}", 1)[-1], value))
                if not list(node) and node.text:
                    properties.append((node.tag.rsplit("}", 1)[-1], node.text))
            if len(properties) > MAX_PROPERTIES:
                raise MetadataError("metadata_limit_exceeded")
        return properties, failures
    except MetadataError:
        raise
    except Exception:
        raise MetadataError("pdf_metadata_invalid") from None


def assess_metadata(data, filename, labels):
    """Worker implementation; callers handling uploaded files use run_inspection."""
    if len(data) > MAX_FILE_BYTES:
        return result("failed", failures=("file_too_large",))
    suffix = Path(filename).suffix.lower()
    if data.startswith(b'%PDF-'):
        suffix = '.pdf'
    elif data.startswith(b'PK\x03\x04'):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if len(archive.infolist()) > 1000:
                    return result('failed', failures=('archive_limit_exceeded',))
                candidates = [extension for extension, part in OFFICE_PARTS.items() if part in archive.namelist()]
                if len(candidates) == 1:
                    suffix = candidates[0]
        except (zipfile.BadZipFile, ValueError, OSError):
            return result('failed', failures=('archive_invalid',))
    source = "pdf_metadata" if suffix == ".pdf" else "native_office" if suffix in OFFICE_PARTS else "unknown"
    try:
        if data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
            raise MetadataError("encrypted_or_legacy_office")
        if suffix in OFFICE_PARTS:
            if not data.startswith(b"PK\x03\x04"):
                raise MetadataError("file_type_mismatch")
            properties, failures = office_properties(data, suffix)
        elif suffix == ".pdf":
            if not data.startswith(b"%PDF-"):
                raise MetadataError("file_type_mismatch")
            properties, failures = pdf_properties(data)
        else:
            return result("unsupported", source, ("file_type_unsupported",))
        if sum(len(name.encode("utf-8")) + len(value.encode("utf-8")) for name, value in properties) > MAX_METADATA_BYTES:
            raise MetadataError("metadata_limit_exceeded")
        claims, groups = [], {}
        for name, value in properties:
            if name.casefold() == "msip_labels":
                for token in value.split(";"):
                    if "=" in token:
                        key, content = token.split("=", 1)
                        match = MSIP.fullmatch(key.strip())
                        if match and guid(match[1]):
                            groups.setdefault(guid(match[1]), {}).setdefault(match[2].lower(), set()).add(content.strip())
            else:
                match = MSIP.fullmatch(name)
                if match and guid(match[1]):
                    groups.setdefault(guid(match[1]), {}).setdefault(match[2].lower(), set()).add(value.strip())
        if len(groups) > MAX_CLAIMS:
            raise MetadataError("metadata_limit_exceeded")
        for label_id, fields in sorted(groups.items()):
            enabled = {value.lower() for value in fields.get("enabled", ())}
            if not enabled or not enabled.issubset({"true", "false"}):
                failures.append("label_enabled_invalid")
            if len(enabled) > 1:
                failures.append("conflicting_label_claims")
            # A conflicting disabled/public claim never suppresses a simultaneously
            # enabled higher classification. Claims remain unauthenticated.
            claim = {"provider": "microsoft_information_protection", "label_id": label_id, "enabled": "true" in enabled}
            names = fields.get("name", set())
            if len(names) == 1:
                name = next(iter(names))
                if len(name) <= 120 and not any(ord(c) < 32 or ord(c) == 127 for c in name):
                    claim["name"] = name
                else:
                    failures.append("label_name_invalid")
            claims.append(claim)
        enabled_ids = {claim["label_id"] for claim in claims if claim["enabled"]}
        literals = set(properties)
        mapped = []
        for label in labels:
            by_guid = bool(enabled_ids.intersection(label.get("external_ids", ())))
            by_property = any((pair["name"], pair["value"]) in literals for pair in label.get("property_matches", ()))
            if by_guid or by_property:
                mapped.append({key: label[key] for key in ("id", "name", "level", "revision")})
                if by_property:
                    claims.append({"provider": "configured_property", "label_id": label["id"], "name": label["name"], "enabled": True})
        if len(claims) > MAX_CLAIMS:
            raise MetadataError("metadata_limit_exceeded")
        output = result("partial" if failures else "inspected", source, sorted(set(failures)))
        output.update(claims=claims, mapped_labels=mapped,
                      highest_level=max((label["level"] for label in mapped), key=LEVELS.get, default=None))
        return output
    except MetadataError as error:
        return result("failed", source, (error.code,))
    except Exception:
        return result("failed", source, ("metadata_invalid",))


def _windows_job(process):
    """Apply limits before the parent sends any untrusted input to the child."""
    import ctypes
    from ctypes import wintypes as w
    class Basic(ctypes.Structure):
        _fields_ = [("process_time", ctypes.c_longlong), ("job_time", ctypes.c_longlong), ("flags", w.DWORD),
                    ("min_working", ctypes.c_size_t), ("max_working", ctypes.c_size_t), ("active", w.DWORD),
                    ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("scheduling", w.DWORD)]
    class IO(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in ("read", "write", "other", "read_bytes", "write_bytes", "other_bytes")]
    class Limits(ctypes.Structure):
        _fields_ = [("basic", Basic), ("io", IO), ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                    ("peak_process", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.argtypes, kernel.CreateJobObjectW.restype = [ctypes.c_void_p, w.LPCWSTR], w.HANDLE
    kernel.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD]
    kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
    kernel.CloseHandle.argtypes = [w.HANDLE]
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise OSError("Cannot create metadata worker limits")
    limits = Limits()
    limits.basic.flags = 0x2000 | 0x100 | 0x8 | 0x2
    limits.basic.active = 1
    limits.basic.process_time = 6 * 10_000_000
    limits.process_memory = 256 * 1024 * 1024
    if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)) or not kernel.AssignProcessToJobObject(job, w.HANDLE(int(process._handle))):
        kernel.CloseHandle(job)
        raise OSError("Cannot limit metadata worker")
    return lambda: kernel.CloseHandle(job)


def run_inspection(data, filename, labels, timeout=WORKER_TIMEOUT):
    if len(data) > MAX_FILE_BYTES:
        return result("failed", failures=("file_too_large",))
    process, close_job = None, None
    try:
        # Windows venv launchers can spawn a second interpreter, which conflicts
        # with the one-process job limit. Launch the native interpreter directly
        # and add only this server's installed dependency directory as code.
        bootstrap = 'import sys,runpy;sys.path.insert(0,'+repr(sysconfig.get_paths()['purelib'])+');p=sys.argv.pop(1);sys.argv[0]=p;runpy.run_path(p,run_name="__main__")'
        process = subprocess.Popen([getattr(sys, '_base_executable', sys.executable), "-I", "-B", '-c', bootstrap, str(Path(__file__).resolve()), "--worker"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if os.name == "nt":
            close_job = _windows_job(process)
        payload = json.dumps({"data": base64.b64encode(data).decode("ascii"), "filename": str(filename)[:256], "labels": labels}).encode()
        output, _ = process.communicate(payload, timeout=timeout)
        if process.returncode or len(output) > 256 * 1024:
            return result("failed", failures=("metadata_worker_failed",))
        response = json.loads(output)
        if not isinstance(response, dict) or response.get("authoritative") is not False:
            raise ValueError("Invalid metadata result")
        return response
    except subprocess.TimeoutExpired:
        return result("failed", failures=("metadata_timeout",))
    except (OSError, ValueError, TypeError):
        return result("failed", failures=("metadata_worker_unavailable",))
    finally:
        if process and process.poll() is None:
            process.kill()
        if process:
            process.communicate()
        if close_job:
            close_job()


def _worker():
    if os.name != "nt":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
    try:
        request = json.loads(sys.stdin.buffer.read(26 * 1024 * 1024))
        data = base64.b64decode(request["data"], validate=True)
        response = assess_metadata(data, request["filename"], request["labels"])
    except Exception:
        response = result("failed", failures=("metadata_worker_failed",))
    sys.stdout.write(json.dumps(response))


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
