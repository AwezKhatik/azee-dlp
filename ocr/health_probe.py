"""Isolated readiness probe: no document input and no recognized text output."""
import json
import os
import runpy
import sys
import tempfile
from pathlib import Path

def main():
    try:
        with tempfile.TemporaryDirectory(prefix="azee-ocr-health-") as cache:
            os.environ["AZEE_OCR_CACHE"] = cache
            os.environ.update(HOME=cache, USERPROFILE=cache, HF_HUB_OFFLINE="1")
            worker = runpy.run_path(str(Path(__file__).with_name("worker.py")))
            engine = worker["create_engine"]()
            from PIL import Image, ImageDraw
            image = Image.new("RGB", (800, 160), "white")
            ImageDraw.Draw(image).text((20, 50), "AZEE OCR HEALTH 2468", fill="black", font_size=40)
            result = worker["recognize_image"](image, engine)
            if "2468" not in result.get("text", ""):
                raise ValueError("selftest")
        print(json.dumps({"ready": True, "engine": worker["ENGINE"], "engine_version": worker["ENGINE_VERSION"], "python": ".".join(map(str, sys.version_info[:3]))}))
    except Exception:
        print(json.dumps({"ready": False, "code": "runtime_or_model_selftest_failed"}))
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
