"""Bounded, content-first routing shared by the endpoint, API and OCR worker.

`filetype` supplies binary signatures. OOXML is validated as a ZIP package using
bounded metadata and content types, never extracted to disk. Text identification
means readable UTF-8 only; it does not establish a language or document category.
"""
from __future__ import annotations

import io
from pathlib import PurePosixPath
import stat
import struct
import zipfile
from xml.etree import ElementTree as ET

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_ZIP_ENTRIES = 3000
MAX_CENTRAL_BYTES = 2 * 1024 * 1024
MAX_TYPES_BYTES = 256 * 1024
TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".html", ".htm", ".log", ".yaml", ".yml",
    ".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".cs", ".cpp", ".h", ".sql", ".ini",
    ".conf", ".env", ".sh", ".ps1", ".properties"}
SUPPORTED_BINARY = {"png", "jpg", "bmp", "webp", "tif", "gif", "pdf"}
ALIASES = {".jpeg": ".jpg", ".tiff": ".tif"}
TYPES_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types"
OFFICE = {
    ".docx": ("word/document.xml", "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
              "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ".pptx": ("ppt/presentation.xml", "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
              "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
}


def _central_directory(data):
    # ZIP's end-of-central-directory is at most 22+65535 bytes from EOF. Inspect
    # its declared counts/size before ZipFile constructs per-member objects.
    start = max(0, len(data) - 65557)
    offset = data.rfind(b"PK\x05\x06", start)
    if offset < 0 or offset + 22 > len(data):
        raise ValueError("corrupt_container")
    _, disk, central_disk, disk_count, count, size, central_offset, comment = struct.unpack_from("<4s4H2LH", data, offset)
    if offset + 22 + comment != len(data) or disk or central_disk or disk_count != count:
        raise ValueError("corrupt_container")
    if count == 65535 or size == 0xFFFFFFFF or central_offset == 0xFFFFFFFF:
        raise ValueError("archive_limit")
    if count > MAX_ZIP_ENTRIES or size > MAX_CENTRAL_BYTES:
        raise ValueError("archive_limit")
    if central_offset + size != offset or (count and data[central_offset:central_offset + 4] != b"PK\x01\x02"):
        raise ValueError("corrupt_container")
    return count


def _office(data):
    count = _central_directory(data)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) != count or len({info.filename for info in infos}) != len(infos):
            raise ValueError("corrupt_container")
        total = 0
        for item in infos:
            name = item.filename
            if (name != item.orig_filename or "\\" in name or name.startswith("/") or ":" in name
                    or ".." in PurePosixPath(name).parts or any(ord(char) < 32 or ord(char) == 127 for char in name)
                    or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError("archive_path")
            total += item.file_size
            if (item.flag_bits & (1 | 64) or item.file_size > 32 * 1024 * 1024 or total > 128 * 1024 * 1024
                    or item.file_size > max(1, item.compress_size) * 300):
                raise ValueError("archive_limit")
            if item.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                raise ValueError("unsupported_archive")
        names = {info.filename for info in infos}
        candidates = [(ext, value) for ext, value in OFFICE.items() if value[0] in names]
        if len(candidates) != 1 or "[Content_Types].xml" not in names:
            raise ValueError("unsupported_archive")
        if archive.getinfo("[Content_Types].xml").file_size > MAX_TYPES_BYTES:
            raise ValueError("archive_limit")
        content = archive.read("[Content_Types].xml")
        if len(content) > MAX_TYPES_BYTES:
            raise ValueError("archive_limit")
        content_text = content.decode('utf-8-sig')
        if '\x00' in content_text or '<!DOCTYPE' in content_text.upper() or '<!ENTITY' in content_text.upper():
            raise ValueError("unsafe_xml")
        root = ET.fromstring(content_text)
        ext, (main, expected, mime) = candidates[0]
        if root.tag != "{" + TYPES_NAMESPACE + "}Types" or not any(
                item.tag == "{" + TYPES_NAMESPACE + "}Override" and item.attrib.get("PartName") == "/" + main
                and item.attrib.get("ContentType") == expected for item in root):
            raise ValueError("signature_mismatch")
        return ext, mime


def identify_file(data: bytes, filename: str = "") -> dict:
    """Identify bytes independently of suffix; never equate unsupported to clean."""
    name = str(filename).replace("\\", "/").rsplit("/", 1)[-1]
    claimed = PurePosixPath(name).suffix.lower()
    claimed = ALIASES.get(claimed, claimed)

    def result(extension="", mime="application/octet-stream", detected=False, supported=False, reason="unknown_format"):
        return {"extension": extension, "mime": mime, "detected": detected,
                "extension_mismatch": bool(claimed and extension and claimed != extension),
                "supported": supported, "reason": reason}

    if not isinstance(data, bytes) or not data or len(data) > MAX_INPUT_BYTES:
        return result(reason="file_limit" if isinstance(data, bytes) and len(data) > MAX_INPUT_BYTES else "empty_or_invalid_file")
    try:
        import filetype
    except ImportError:
        return result(reason="identification_unavailable")
    try:
        kind = filetype.guess(data)
    except Exception:
        return result(reason="identification_failed")
    ext = "." + kind.extension if kind else ""
    ext = ALIASES.get(ext, ext)
    if (kind and kind.extension in {"zip", "docx", "pptx", "xlsx"}) or data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        try:
            office_ext, office_mime = _office(data)
            return result(office_ext, office_mime, True, True, "content_identified")
        except (ValueError, UnicodeError, zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, ET.ParseError) as error:
            known = {"corrupt_container", "archive_limit", "archive_path", "unsupported_archive", "unsafe_xml", "signature_mismatch"}
            reason = str(error) if str(error) in known else "corrupt_container"
            return result(".zip", "application/zip", True, False, reason)
    if kind:
        supported = ext.lstrip(".") in SUPPORTED_BINARY
        return result(ext, kind.mime, True, supported, "content_identified" if supported else "unsupported_format")
    try:
        text = data.decode("utf-8-sig")
        # NUL and binary control bytes are not safe plain text. Unicode format
        # characters remain available to the existing normalization/classifier.
        if any(ord(char) < 32 and char not in "\t\r\n\f" or ord(char) == 127 for char in text):
            return result(reason="binary_content")
        if not text:
            return result(reason="empty_or_invalid_file")
        extension = claimed if claimed in TEXT_EXTENSIONS else ".txt"
        return result(extension, "text/plain", True, True, "text_utf8")
    except UnicodeError:
        return result(reason="binary_content")
