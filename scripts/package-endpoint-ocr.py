"""Build the dashboard offline OCR archive from a verified, current runtime."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import zipfile

PROJECT = Path(__file__).resolve().parents[1]
OCR_SOURCE = PROJECT / "ocr"
SOURCE_FILES = {
    "worker.py": OCR_SOURCE / "worker.py",
    "documents.py": OCR_SOURCE / "documents.py",
    "health_probe.py": OCR_SOURCE / "health_probe.py",
    "model-hashes.json": OCR_SOURCE / "model-hashes.json",
    "file_identification.py": OCR_SOURCE / "client/azee_ocr/file_identification.py",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def archive_entry(archive, name, source):
    entry = zipfile.ZipInfo(name)
    entry.compress_type = zipfile.ZIP_DEFLATED
    if isinstance(source, bytes):
        archive.writestr(entry, source)
    else:
        entry.file_size = source.stat().st_size
        with source.open("rb") as incoming, archive.open(entry, "w") as outgoing:
            shutil.copyfileobj(incoming, outgoing, 1024 * 1024)


def build(runtime, output):
    verify = runpy.run_path(str(PROJECT / "scripts/verify-ocr-package.py"))["verify"]
    verified = verify(runtime)
    for filename, source in SOURCE_FILES.items():
        if digest(runtime / "worker" / filename) != digest(source):
            raise ValueError(f"Stale packaged source: {filename}; rebuild the runtime")
    installer = PROJECT / "scripts/setup-ocr.ps1"
    manifest = runtime / "manifest.json"
    manifest_hash = digest(manifest)
    setup = (PROJECT / "agent/windows_bundle/Setup-Endpoint-OCR.ps1").read_bytes()
    for name, value in (("Installer", digest(installer)), ("Manifest", manifest_hash)):
        pattern = rb"(?m)^\$expected" + name.encode() + rb"='[0-9a-f]{64}'(?=\r?$)"
        setup, matches = re.subn(pattern, f"$expected{name}='{value}'".encode(), setup)
        if matches != 1:
            raise ValueError(f"Missing unique {name} checksum field in setup template")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, suffix=".zip", delete=False) as temporary:
        staged = Path(temporary.name)
    try:
        with zipfile.ZipFile(staged, "w") as archive:
            archive_entry(archive, "Install-Azee-OCR.ps1", installer)
            archive_entry(archive, "Setup-Endpoint-OCR.ps1", setup)
            for path in sorted(runtime.rglob("*")):
                if path.is_file():
                    archive_entry(archive, "Azee-OCR-runtime/" + path.relative_to(runtime).as_posix(), path)
        with zipfile.ZipFile(staged) as archive:
            if archive.testzip() is not None:
                raise ValueError("Packaged archive failed integrity verification")
        archive_hash = digest(staged)
        staged.replace(output)
    finally:
        staged.unlink(missing_ok=True)
    output.with_suffix(".zip.sha256").write_text(f"{archive_hash}  {output.name}\n", encoding="ascii")
    return {**verified, "archive_sha256": archive_hash, "manifest_sha256": manifest_hash,
            "archive_bytes": output.stat().st_size}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.runtime.resolve(strict=True), args.output.resolve())))
