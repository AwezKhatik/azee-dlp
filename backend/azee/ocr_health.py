"""Explicit administrator readiness check in a bounded disposable subprocess."""
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from fastapi import Depends, HTTPException
from starlette.concurrency import run_in_threadpool

_lock = threading.Lock()


def start_background_check(app, settings=None):
    """Start one nonblocking process/model selftest; never change enforcement."""
    if getattr(app.state, "ocr_health_started", False):
        return getattr(app.state, "ocr_health_thread", None)
    app.state.ocr_health_started = True
    if os.getenv("AZEE_OCR_STARTUP_CHECK", "true").lower() not in {"true", "1", "yes"}:
        app.state.ocr_health_result = {"ready": False, "code": "startup_check_disabled", "state": "skipped"}
        return None
    if settings is None:
        try:
            from azee_ocr import _settings
        except ImportError:
            app.state.ocr_health_result = {"ready": False, "code": "ocr_client_unavailable", "state": "skipped"}
            return None
        settings = _settings()
    if settings.get("AZEE_OCR_ENABLED", "false").lower() not in {"true", "1", "yes"}:
        app.state.ocr_health_result = {"ready": False, "code": "local_ocr_disabled", "state": "skipped"}
        return None
    factory = getattr(app.state, "factory", None)
    if factory:
        from .db import Config
        with factory() as db:
            stored = db.get(Config, "ocr_settings")
            if stored and not stored.body.get("enabled", True):
                app.state.ocr_health_result = {"ready": False, "code": "server_ocr_disabled", "state": "skipped"}
                return None
    app.state.ocr_health_result = {"ready": False, "code": "startup_check_running", "state": "running"}

    def run():
        with _lock:
            try:
                result = check_health(settings)
            except Exception:
                result = {"ready": False, "code": "runtime_or_model_selftest_failed"}
            app.state.ocr_health_result = dict(result, state="complete")
    thread = threading.Thread(target=run, name="azee-ocr-startup-check", daemon=True)
    app.state.ocr_health_thread = thread
    thread.start()
    return thread

def _run_probe(command, env, timeout):
    from azee_ocr import _memory, _windows_descendants
    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               creationflags=0x08000000 if os.name == "nt" else 0)
    deadline = time.monotonic() + timeout
    try:
        while True:
            if time.monotonic() >= deadline or _memory(process) > 1536*1024*1024:
                raise subprocess.TimeoutExpired("health-check", timeout)
            try:
                output, _ = process.communicate(timeout=.1)
                return subprocess.CompletedProcess(command, process.returncode, output, b"")
            except subprocess.TimeoutExpired:
                pass
    finally:
        if process.poll() is None:
            if os.name == "nt":
                import ctypes
                kernel=ctypes.windll.kernel32
                for pid in _windows_descendants(process.pid)-{process.pid}:
                    handle=kernel.OpenProcess(1,False,pid)
                    if handle:
                        try: kernel.TerminateProcess(ctypes.c_void_p(handle),1)
                        finally: kernel.CloseHandle(ctypes.c_void_p(handle))
            process.kill()
            process.communicate(timeout=5)

def check_health(settings=None, timeout=90):
    if settings is None:
        try:
            from azee_ocr import _settings
        except ImportError:
            return {"ready": False, "code": "ocr_client_unavailable"}
        settings = _settings()
    started = time.monotonic()
    python = Path(settings.get("AZEE_OCR_PYTHON", "__missing__"))
    worker = Path(settings.get("AZEE_OCR_WORKER", "__missing__"))
    models = Path(settings.get("AZEE_OCR_MODELS", "__missing__"))
    probe = worker.with_name("health_probe.py")
    if not all(p.is_absolute() and p.is_file() for p in (python, worker, probe)) or not models.is_absolute() or not models.is_dir():
        return {"ready": False, "code": "runtime_paths_missing"}
    env = {k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","PATH","PATHEXT","TEMP","TMP"}}
    env.update({k:v for k,v in settings.items() if k.startswith("AZEE_OCR_") and isinstance(v,str)})
    env.update(HF_HUB_OFFLINE="1", PYTHONIOENCODING="utf-8")
    try:
        run = _run_probe([str(python), "-I", "-B", str(probe)], env, timeout)
        # Libraries can print startup diagnostics; only accept the final bounded JSON line.
        line = run.stdout[-8192:].splitlines()[-1]
        result = json.loads(line)
        ready = run.returncode == 0 and result.get("ready") is True and result.get("engine") == "EasyOCR" and result.get("engine_version") == "1.7.2"
        return {"ready": ready, "code": "ready" if ready else "runtime_or_model_selftest_failed",
                "engine": "EasyOCR", **({"engine_version": "1.7.2"} if ready else {}), "duration_ms": round((time.monotonic()-started)*1000)}
    except subprocess.TimeoutExpired:
        return {"ready": False, "code": "health_check_timeout"}
    except Exception:
        return {"ready": False, "code": "runtime_or_model_selftest_failed"}

def register(app, transaction, security, admin):
    @app.get("/api/ocr/health-check")
    def cached_health(user=Depends(admin)):
        return getattr(app.state, "ocr_health_result", {"ready": False, "code": "not_checked", "state": "not_started"})

    @app.post("/api/ocr/health-check")
    async def health_check(user=Depends(admin)):
        if not _lock.acquire(blocking=False):
            raise HTTPException(409, "OCR health check already running")
        try:
            result = await run_in_threadpool(check_health)
            app.state.ocr_health_result = dict(result, state="complete")
            with transaction() as db:
                security.audit(db, user["username"], "ocr.health.checked", result["code"])
            return result
        finally:
            _lock.release()
