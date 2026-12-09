import importlib.util
import io
import os
from pathlib import Path
import sys
import tempfile
import subprocess
import time
import ctypes
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "client"))
import azee_ocr


class ClientTests(unittest.TestCase):
    def tearDown(self):
        azee_ocr._stop()

    def test_disabled_fails_closed(self):
        with patch.dict(os.environ, {"AZEE_OCR_ENABLED": "false"}):
            with self.assertRaises(azee_ocr.OCRError):
                azee_ocr.extract_image(b"image", "x.png")

    def test_input_limit(self):
        for value in (b"", b"x" * (azee_ocr.MAX_INPUT + 1)):
            with self.assertRaises(azee_ocr.OCRError):
                azee_ocr.extract_image(value, "x.png")

    def test_busy_has_no_unbounded_queue(self):
        azee_ocr._lock.acquire()
        try:
            with self.assertRaisesRegex(azee_ocr.OCRError, "busy"):
                azee_ocr.extract_image(b"x", "x.png")
        finally:
            azee_ocr._lock.release()

    def test_config_data_allowlist_and_env_override(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "ocr.json"
            config.write_text(json.dumps({"AZEE_OCR_ENABLED": "true", "UNRELATED_SECRET": "ignored",
                                          "AZEE_OCR_PYTHON": sys.executable,
                                          "AZEE_OCR_WORKER": __file__, "AZEE_OCR_MODELS": tmp}))
            with patch.dict(os.environ, {"AZEE_OCR_CONFIG": str(config)}, clear=True):
                self.assertEqual(azee_ocr.availability()["status"], "configured")
                self.assertNotIn("UNRELATED_SECRET", azee_ocr._settings())
                with patch.dict(os.environ, {"AZEE_OCR_ENABLED": "false"}):
                    self.assertEqual(azee_ocr.availability()["status"], "disabled")

    def test_missing_worker_not_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AZEE_OCR_ENABLED": "true", "AZEE_OCR_PYTHON": sys.executable,
                                        "AZEE_OCR_MODELS": tmp, "AZEE_OCR_WORKER": str(Path(tmp)/"missing.py")}):
                self.assertEqual(azee_ocr.availability()["status"], "unavailable")

    def fake_worker(self, program, expected_error=True):
        with tempfile.TemporaryDirectory() as tmp:
            worker = Path(tmp) / "fake.py"
            worker.write_text(program)
            with patch.dict(os.environ, {"AZEE_OCR_ENABLED": "true", "AZEE_OCR_PYTHON": sys.executable,
                                        "AZEE_OCR_WORKER": str(worker), "AZEE_OCR_MODELS": tmp,
                                        "AZEE_OCR_TIMEOUT_SECONDS": "1"}):
                if expected_error:
                    with self.assertRaises(azee_ocr.OCRError) as raised:
                        azee_ocr.extract_image(b"x", "ignored.png")
                    return raised.exception
                else:
                    return azee_ocr.extract_image(b"x", "ignored.png")

    def test_crash(self):
        self.fake_worker("raise RuntimeError('private content must not escape')")

    def test_timeout(self):
        error = self.fake_worker("import time; time.sleep(5)")
        self.assertEqual(error.code, "ocr_timeout")
        self.assertIsNone(azee_ocr._process)

    def test_output_bound(self):
        self.fake_worker("import sys; sys.stdout.write('x'*2200000); sys.stdout.flush()")

    def test_empty_recognition(self):
        self.fake_worker("print('{\"inspection_status\":\"inspected\",\"text\":\"\"}')")

    def test_roundtrip(self):
        result = self.fake_worker("import json,sys; r=json.loads(sys.stdin.readline()); print(json.dumps({'schema_version':1,'file_type':'png','inspection_status':'inspected','text':'synthetic','segments':[{'id':'1','text':'synthetic','method':'ocr','source':{'frame':1},'start':0,'end':9,'confidence':0.99,'bbox':[0,0,10,10]}],'coverage':{k+'_'+s:1 for k in ('pages','images','frames','units') for s in ('total','scanned')},'failures':[]}))", False)
        self.assertEqual(result["text"], "synthetic")

    @unittest.skipUnless(os.name=='nt','Windows launcher process-tree guard')
    def test_windows_descendants_memory_and_stop(self):
        process=subprocess.Popen([sys.executable,'-u','-c',"import subprocess,sys,time; child=subprocess.Popen([sys.executable,'-c','import time; data=bytearray(32*1024*1024);time.sleep(20)']);print(child.pid,flush=True);time.sleep(20)"],stdout=subprocess.PIPE,stdin=subprocess.PIPE)
        azee_ocr._process=process
        process.stdout.readline()
        time.sleep(.3)
        self.assertGreater(azee_ocr._memory(process),32*1024*1024)
        descendants=azee_ocr._windows_descendants(process.pid)
        self.assertGreater(len(descendants),1)
        kernel=ctypes.windll.kernel32
        handles=[kernel.OpenProcess(0x100000|0x1000,False,pid) for pid in descendants]
        azee_ocr._stop()
        for handle in handles:
            if handle:
                try:self.assertEqual(kernel.WaitForSingleObject(ctypes.c_void_p(handle),3000),0)
                finally:kernel.CloseHandle(handle)


if __name__ == "__main__":
    unittest.main()
