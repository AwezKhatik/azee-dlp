"""Run only the synthetic evaluation corpus; persist no recognized text."""
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "client"))
from azee_ocr import extract_image, OCRError

project = ROOT.parent
config = json.loads((project / ".local/ocr.json").read_text(encoding="utf-8-sig"))
os.environ.update(config)
manifest_path = Path(sys.argv[1]).resolve()
manifest = json.loads(manifest_path.read_text())
if manifest.get("synthetic") is not True:
    raise SystemExit("Only explicitly synthetic fixtures are accepted")
rows = []
for fixture in manifest["fixtures"]:
    started = time.monotonic()
    try:
        data = (manifest_path.parent / fixture["file"]).read_bytes()
        result = extract_image(data, fixture["file"])
        target = "".join(fixture["target_text"].split()).lower()
        retained = target in "".join(result["text"].split()).lower()
        rows.append({"id": fixture["id"], "status": "inspected", "target_retained": retained,
                     "blocks": len(result["blocks"]), "seconds": round(time.monotonic()-started, 3)})
    except OCRError:
        rows.append({"id": fixture["id"], "status": "inspection_failed"})
print(json.dumps(rows, indent=2))
