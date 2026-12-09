"""Credential-free, bounded local OCR subprocess adapter."""
import atexit
import base64
import ctypes
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time

MAX_INPUT = 16 * 1024 * 1024
MAX_OUTPUT = 2 * 1024 * 1024
_lock = threading.Lock()
_process = None
_config = None
_cache = None


def _settings():
    keys = ("AZEE_OCR_ENABLED", "AZEE_OCR_PYTHON", "AZEE_OCR_WORKER", "AZEE_OCR_MODELS",
            "AZEE_OCR_TIMEOUT_SECONDS", "AZEE_OCR_MAX_PAGES", "AZEE_OCR_MAX_FRAMES",
            "AZEE_OCR_MAX_PIXELS", "AZEE_OCR_MAX_TOTAL_PIXELS", "AZEE_OCR_MAX_FILE_BYTES",
            "AZEE_OCR_CPU_THREADS", "AZEE_OCR_DEVICE", "AZEE_OCR_PROFILE")
    values = {}
    config = os.getenv("AZEE_OCR_CONFIG")
    if not config and os.getenv("LOCALAPPDATA"):
        config = str(Path(os.environ["LOCALAPPDATA"]) / "Azee-DLP" / "ocr.json")
    if config:
        try:
            path = Path(config)
            if path.stat().st_size <= 8192:
                source = json.loads(path.read_text(encoding="utf-8-sig"))
                if isinstance(source, dict):
                    values = {k: v for k, v in source.items() if k in keys and isinstance(v, str)}
        except (OSError, ValueError):
            pass
    values.update({key: os.environ[key] for key in keys if key in os.environ})
    return values


class OCRError(RuntimeError):
    """Inspection could not be completed; never interpreted as clean content."""

    def __init__(self, message, code="extraction_failed"):
        super().__init__(message)
        self.code = code


def availability():
    settings = _settings()
    enabled = settings.get("AZEE_OCR_ENABLED", "false").lower() in {"true", "1", "yes"}
    configured = all(Path(settings.get(k, "__missing__")).is_absolute() and
                     (Path(settings[k]).is_dir() if k == "AZEE_OCR_MODELS" else Path(settings[k]).is_file())
                     for k in ("AZEE_OCR_PYTHON", "AZEE_OCR_MODELS", "AZEE_OCR_WORKER"))
    return {"enabled": enabled, "configured": configured,
            "status": "configured" if enabled and configured else "disabled" if not enabled else "unavailable"}


def _stop():
    global _process
    process, _process = _process, None
    if process:
        if os.name=='nt':
            # Windows venv launchers can own the actual Python worker as a child.
            for pid in _windows_descendants(process.pid)-{process.pid}:
                handle=ctypes.windll.kernel32.OpenProcess(1,False,pid)
                if handle:
                    try: ctypes.windll.kernel32.TerminateProcess(ctypes.c_void_p(handle),1)
                    finally: ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(handle))
        process.kill()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        for stream in (process.stdin, process.stdout):
            if stream:
                stream.close()


atexit.register(_stop)


def _windows_descendants(pid):
    from ctypes import wintypes
    class Entry(ctypes.Structure):
        _fields_=[('dwSize',wintypes.DWORD),('cntUsage',wintypes.DWORD),('pid',wintypes.DWORD),
                  ('heap',ctypes.c_size_t),('module',wintypes.DWORD),('threads',wintypes.DWORD),
                  ('parent',wintypes.DWORD),('priority',wintypes.LONG),('flags',wintypes.DWORD),('exe',wintypes.WCHAR*260)]
    kernel=ctypes.windll.kernel32
    kernel.CreateToolhelp32Snapshot.restype=wintypes.HANDLE
    kernel.OpenProcess.restype=wintypes.HANDLE
    kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
    kernel.Process32FirstW.argtypes=[wintypes.HANDLE,ctypes.c_void_p]
    kernel.Process32NextW.argtypes=[wintypes.HANDLE,ctypes.c_void_p]
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    snapshot=kernel.CreateToolhelp32Snapshot(2,0)
    parents={}
    if snapshot and snapshot!=ctypes.c_void_p(-1).value:
        try:
            entry=Entry();entry.dwSize=ctypes.sizeof(entry)
            ok=kernel.Process32FirstW(snapshot,ctypes.byref(entry))
            while ok:
                parents[entry.pid]=entry.parent
                ok=kernel.Process32NextW(snapshot,ctypes.byref(entry))
        finally:kernel.CloseHandle(snapshot)
    pids={pid}
    while True:
        expanded=pids|{child for child,parent in parents.items() if parent in pids}
        if expanded==pids:return pids
        pids=expanded


def _memory(process):
    if os.name == "nt":
        from ctypes import wintypes
        class Counters(ctypes.Structure):
            _fields_ = [("cb", ctypes.c_ulong), ("faults", ctypes.c_ulong)] + [(n, ctypes.c_size_t) for n in
                ("peak", "working", "pool_peak", "pool", "nonpaged_peak", "nonpaged", "pagefile", "peak_pagefile")]
        kernel=ctypes.windll.kernel32
        kernel.OpenProcess.restype=wintypes.HANDLE
        kernel.OpenProcess.argtypes=[wintypes.DWORD,wintypes.BOOL,wintypes.DWORD]
        kernel.CloseHandle.argtypes=[wintypes.HANDLE]
        pids=_windows_descendants(process.pid)
        total=0
        for pid in pids:
            handle=kernel.OpenProcess(0x1000|0x10,False,pid)
            if handle:
                try:
                    counters=Counters();counters.cb=ctypes.sizeof(counters)
                    if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(handle),ctypes.byref(counters),counters.cb):total+=counters.working
                finally:kernel.CloseHandle(handle)
        return total
    else:
        try:
            return int(Path(f"/proc/{process.pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        except (OSError, ValueError, IndexError):
            pass
    return 0


def extract_document(data: bytes, filename: str, ocr_enabled: bool = True) -> dict:
    global _process, _config, _cache
    if not isinstance(data, bytes) or not data or len(data) > MAX_INPUT:
        raise OCRError("OCR input is empty or exceeds the 16 MiB limit", "ocr_input_limit")
    if not _lock.acquire(blocking=False):
        raise OCRError("OCR worker is busy; retry inspection", "ocr_worker_busy")
    try:
        if availability()["status"] != "configured" and ocr_enabled:
            raise OCRError("Local OCR is disabled or unavailable", "ocr_runtime_unavailable")
        settings = _settings()
        worker = Path(settings["AZEE_OCR_WORKER"]).resolve()
        python = Path(settings["AZEE_OCR_PYTHON"]).resolve()
        models = Path(settings["AZEE_OCR_MODELS"]).resolve()
        config = (str(python), str(worker), str(models), tuple(sorted(settings.items())))
        deadline = time.monotonic() + min(600, max(1, float(settings.get("AZEE_OCR_TIMEOUT_SECONDS", "120"))))
        if config != _config or _process is None or _process.poll() is not None:
            _stop()
            if not worker.is_file() or not python.is_file() or not models.is_dir():
                raise OCRError("Local OCR runtime configuration is invalid", "ocr_runtime_unavailable")
            if _cache is None:
                _cache = tempfile.TemporaryDirectory(prefix="azee-ocr-", ignore_cleanup_errors=True)
                # Registered after TemporaryDirectory's finalizer: stop the child
                # before Windows attempts to remove its current directory.
                atexit.register(_stop)
            env = {k: v for k, v in os.environ.items() if k.upper() in
                   {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "TEMP", "TMP"}}
            env.update(AZEE_OCR_MODELS=str(models), AZEE_OCR_CACHE=_cache.name,
                       USERPROFILE=_cache.name, HOME=_cache.name,
                       HF_HUB_OFFLINE="1",
                       PYTHONIOENCODING="utf-8", OMP_NUM_THREADS="4")
            env.update({k:v for k,v in settings.items() if k not in {"AZEE_OCR_PYTHON","AZEE_OCR_WORKER","AZEE_OCR_MODELS","AZEE_OCR_ENABLED"}})
            _process = subprocess.Popen([str(python), "-I", "-B", "-u", str(worker)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env,
                                        cwd=_cache.name, creationflags=0x08000000 if os.name == "nt" else 0)
            _config = config
        process = _process
        result = []
        def exchange():
            try:
                safe_filename=str(filename).replace("\\","/").rsplit("/",1)[-1]
                if not safe_filename or len(safe_filename)>255: raise ValueError("Filename limit")
                request = json.dumps({"data": base64.b64encode(data).decode("ascii"), "filename":safe_filename,"ocr_enabled":bool(ocr_enabled)}, separators=(",", ":")).encode() + b"\n"
                process.stdin.write(request)
                process.stdin.flush()
                line = process.stdout.readline(MAX_OUTPUT + 1)
                if len(line) > MAX_OUTPUT or not line.endswith(b"\n"):
                    raise ValueError()
                result.append(json.loads(line))
            except Exception:
                result.append(None)
        thread = threading.Thread(target=exchange, daemon=True)
        thread.start()
        while thread.is_alive():
            timed_out = time.monotonic() >= deadline
            if timed_out or _memory(process) > 1536 * 1024 * 1024:
                _stop()
                thread.join(timeout=2)
                raise OCRError("OCR inspection exceeded processing limits",
                               "ocr_timeout" if timed_out else "ocr_resource_limit")
            thread.join(timeout=0.05)
        value = result[0] if result else None
        if not isinstance(value, dict) or value.get("inspection_status") not in {"inspected","partial","failed"}:
            _stop()
            raise OCRError("OCR inspection incomplete or unavailable")
        if value.get("engine") == "PaddleOCR":
            _stop()
            raise OCRError("The configured worker must use EasyOCR", "ocr_runtime_unavailable")
        if not isinstance(value.get("text"), str) or len(value["text"].encode()) > 1024 * 1024:
            _stop()
            raise OCRError("OCR output is incomplete or exceeds limits")
        if value.get("schema_version")!=1 or not isinstance(value.get("segments"),list) or not isinstance(value.get("coverage"),dict) or not isinstance(value.get("failures"),list):
            _stop()
            raise OCRError("Invalid document extraction response")
        if len(value["segments"])>12000 or len(value["failures"])>500:
            raise OCRError("Document extraction response exceeds limits")
        for segment in value["segments"]:
            if not isinstance(segment,dict) or segment.get("method") not in {"native","ocr"} or not isinstance(segment.get("text"),str) or not isinstance(segment.get("source"),dict):
                raise OCRError("Invalid extraction segment")
            start,end=segment.get("start"),segment.get("end")
            if type(start)!=int or type(end)!=int or not 0<=start<=end<=len(value["text"]) or value["text"][start:end]!=segment["text"]:
                raise OCRError("Invalid extraction offsets")
        for key in (k+"_"+s for k in ("pages","images","frames","units") for s in ("total","scanned")):
            if type(value["coverage"].get(key))!=int or not 0<=value["coverage"][key]<=100000:
                raise OCRError("Invalid extraction coverage")
        if value["inspection_status"]=="inspected" and (value["failures"] or any(value["coverage"][k+"_scanned"]!=value["coverage"][k+"_total"] for k in ("pages","images","frames","units"))):
            raise OCRError("Inconsistent extraction coverage")
        return value
    except OCRError:
        raise
    except Exception:
        _stop()
        raise OCRError("Local OCR inspection failed") from None
    finally:
        _lock.release()


def extract_image(data: bytes, filename: str) -> dict:
    """Legacy image API. Incomplete inspection always fails closed."""
    value=extract_document(data,filename)
    if value["inspection_status"]!="inspected" or not value["text"].strip():
        raise OCRError("OCR inspection incomplete or unavailable")
    value["blocks"]=[{"text":s["text"],"confidence":s.get("confidence"),"bbox":s.get("bbox")} for s in value["segments"] if s["method"]=="ocr"]
    return value
