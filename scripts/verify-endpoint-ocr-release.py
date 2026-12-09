"""Validate a rebuilt Windows OCR kit locally without changing live agent settings."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "ocr/client"))
import azee_ocr


def verify(runtime, archive):
    verify_package = runpy.run_path(str(PROJECT / "scripts/verify-ocr-package.py"))["verify"]
    metadata = verify_package(runtime)
    worker = runtime / "worker/worker.py"
    python = runtime / "python/python.exe"
    os.environ.update(AZEE_OCR_ENABLED="true", AZEE_OCR_PYTHON=str(python),
                      AZEE_OCR_WORKER=str(worker), AZEE_OCR_MODELS=str(runtime / "models"),
                      AZEE_OCR_PROFILE="english", AZEE_OCR_DEVICE="cpu", AZEE_OCR_CPU_THREADS="2")
    with tempfile.TemporaryDirectory(prefix="azee-ocr-release-") as temporary:
        import zipfile

        staging = Path(temporary)
        with zipfile.ZipFile(archive) as kit:
            for name in ("manifest.json", "worker/worker.py", "worker/documents.py",
                         "worker/model-hashes.json", "worker/health_probe.py", "worker/file_identification.py"):
                if kit.read("Azee-OCR-runtime/" + name) != (runtime / name).read_bytes():
                    raise ValueError("Archive and verified runtime differ: " + name)
            for name in ("Setup-Endpoint-OCR.ps1", "Install-Azee-OCR.ps1"):
                (staging / name).write_bytes(kit.read(name))
        # Windows PowerShell must resolve its own built-in modules even when
        # the verifier was started from PowerShell 7.
        bootstrap_env = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
        bootstrap_env["LOCALAPPDATA"] = str(staging / "profile")
        subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-File",
                        str(staging / "Setup-Endpoint-OCR.ps1"), "-RuntimePath", str(runtime)],
                       env=bootstrap_env, timeout=240, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        profile = staging / "profile/Azee-DLP/ocr.json"
        config = json.loads(profile.read_text(encoding="utf-8-sig"))
        assert config["AZEE_OCR_ENABLED"] == "true" and Path(config["AZEE_OCR_WORKER"]) == worker
        image = staging / "synthetic.png"
        generate = (
            "import sys; from PIL import Image, ImageDraw; "
            "im=Image.new('RGB',(850,180),'white'); "
            "ImageDraw.Draw(im).text((20,50),'AZEE OCR RELEASE 2468',fill='black',font_size=45); "
            "im.save(sys.argv[1])"
        )
        subprocess.run([str(python), "-I", "-B", "-c", generate, str(image)], timeout=30, check=True)
        payload = image.read_bytes()
        for _ in range(2):
            try:
                result = azee_ocr.extract_document(payload, image.name)
                assert result["inspection_status"] == "inspected" and result["ocr_attempted"]
                assert result["engine_version"] == "1.7.2" and "2468" in result["text"]
            finally:
                azee_ocr._stop()
        confidence_check = """
import runpy, sys
from PIL import Image
sys.path.insert(0, sys.argv[1])
from documents import extract_document
recognize = runpy.run_path(sys.argv[1] + '/worker.py')['recognize_image']
class Engine:
    def readtext(self, image, **options):
        return [
            ([[0,0],[90,0],[90,20],[0,20]], 'Account number', .99),
            ([[0,5],[90,5],[90,23],[0,23]], 'discarded', .59),
            ([[0,22],[90,22],[90,42],[0,42]], '123456789', .98),
        ]
from io import BytesIO
image = BytesIO()
Image.new('RGB', (100, 50)).save(image, format='PNG')
report = extract_document(image.getvalue(), 'synthetic.png', lambda im: recognize(im, Engine()))
assert report['inspection_status'] == 'partial'
assert report['text'] == 'Account number' + chr(12) + '123456789'
assert report['coverage']['frames_scanned'] == 0
assert report['failures'][0]['code'] == 'uncertain_recognition'
"""
        subprocess.run([str(python), "-I", "-B", "-c", confidence_check, str(worker.parent)],
                       timeout=30, check=True)
        os.environ["AZEE_OCR_MODELS"] = str(staging / "missing-models")
        try:
            azee_ocr.extract_document(payload, image.name)
        except azee_ocr.OCRError as error:
            assert error.code == "ocr_runtime_unavailable"
        else:
            raise AssertionError("Missing model directory was accepted")
    return {**metadata, "bootstrap": "passed", "packaged_restart": "passed",
            "engine": "EasyOCR", "engine_version": result["engine_version"],
            "missing_models": "rejected", "packaged_mixed_confidence": "passed"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.runtime.resolve(strict=True), args.archive.resolve(strict=True))))
