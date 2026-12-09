"""Private stdio worker. No HTTP interface, input paths, or retained OCR text."""
import base64
import hashlib
import importlib.metadata
import io
import json
import os
from pathlib import Path
import sys
import math

# The worker is launched with -I; import only its adjacent reviewed modules.
sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parent
MAX_REQUEST = 24 * 1024 * 1024
MAX_PIXELS = 12_000_000
MAX_TEXT = 1024 * 1024


def join_regions(blocks):
    """Conservative adjacent-line grouping; formfeed fences remote regions.

    Coordinates refer to the input image. This is a layout
    heuristic, not semantic reading order or proof of complete page coverage.
    """
    def bounds(block):
        box = block["bbox"]
        if len(box) == 4 and all(isinstance(v, (int, float)) for v in box):
            return box
        return [min(p[0] for p in box), min(p[1] for p in box),
                max(p[0] for p in box), max(p[1] for p in box)]
    output = []
    previous = None
    for block in blocks:
        current = bounds(block)
        separator = "\n"
        if previous is not None:
            height = max(1, previous[3]-previous[1], current[3]-current[1])
            vertical_gap = current[1]-previous[3]
            aligned = abs(current[0]-previous[0]) <= height * 2
            adjacent = -height * 0.5 <= vertical_gap <= height * 1.5
            if block.get('fence_before') or not (aligned and adjacent):
                separator = "\f"
            output.append(separator)
        output.append(block["text"])
        previous = current
    return "".join(output)


def verify_models(models, manifest_path=None):
    models = models.resolve(strict=True)
    manifest_path = manifest_path or ROOT / "model-hashes.json"
    if manifest_path.stat().st_size > 8192:
        raise ValueError("Invalid model manifest")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    required = {"craft_mlt_25k.pth", "english_g2.pth"}
    verified = set()
    for item in manifest:
        relative = Path(item["file"]).relative_to("models")
        if relative.as_posix() not in required or relative.name in verified:
            raise ValueError("Unexpected model")
        path = (models / relative).resolve(strict=True)
        if not path.is_relative_to(models) or path.stat().st_size != item["bytes"]:
            raise ValueError("Invalid model")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != item["sha256"]:
                raise ValueError("Invalid model")
        verified.add(relative.name)
    if verified != required:
        raise ValueError("Missing model")


ENGINE = "EasyOCR"
ENGINE_VERSION = "1.7.2"


def verify_runtime():
    if sys.version_info[:2] != (3, 11):
        raise ValueError("Runtime version")
    for name, version in {"easyocr": ENGINE_VERSION, "torch": "2.9.1",
                          "torchvision": "0.24.1", "Pillow": "13.0.0",
                          "pypdfium2": "5.14.0"}.items():
        if importlib.metadata.version(name).split("+", 1)[0] != version:
            raise ValueError("Runtime version")


def create_engine():
    verify_runtime()
    if os.getenv("AZEE_OCR_DEVICE", "cpu") != "cpu" or os.getenv("AZEE_OCR_PROFILE", "english") != "english":
        raise ValueError("Only the reviewed English CPU profile is supported")
    models = Path(os.environ["AZEE_OCR_MODELS"]).resolve(strict=True)
    verify_models(models)
    cache = Path(os.environ["AZEE_OCR_CACHE"])
    import socket

    def deny(*args, **kwargs):
        raise OSError("OCR network disabled")

    socket.socket.connect = deny
    socket.socket.connect_ex = deny
    socket.create_connection = deny
    import torch
    from easyocr import Reader

    torch.set_num_threads(min(16, max(1, int(os.getenv("AZEE_OCR_CPU_THREADS", "4")))))
    return Reader(["en"], gpu=False, model_storage_directory=str(models),
                  user_network_directory=str(cache / "user_network"), download_enabled=False)


def inspect(data, engine):
    from PIL import Image, ImageOps
    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    if not data or len(data) > 16 * 1024 * 1024:
        raise ValueError("Input limit")
    with Image.open(io.BytesIO(data)) as image:
        if image.format not in {"PNG", "JPEG", "BMP", "TIFF"} or getattr(image, "n_frames", 1) != 1:
            raise ValueError("Unsupported image")
        if image.width * image.height > MAX_PIXELS:
            raise ValueError("Pixel limit")
        image.load()
        image = ImageOps.exif_transpose(image).convert("RGB")
    return recognize_image(image, engine)


def recognize_image(image, engine):
    import numpy as np
    array = np.asarray(image.convert("RGB"))[:, :, ::-1].copy()
    blocks = []
    uncertain = fence_before = False
    # Rotating a wide line can make the recognizer prefer one high-confidence
    # character over the full horizontal text. Restrict rotation trials to
    # portrait inputs where sideways lines are more likely.
    rotations = [90, 180, 270] if image.height > image.width else None
    for box, text, score in engine.readtext(array, detail=1, paragraph=False, workers=0,
                                            rotation_info=rotations):
        score = float(score)
        if not math.isfinite(score) or not 0.60 <= score <= 1:
            uncertain = fence_before = True
            continue
        if text.strip():
            blocks.append({"text": text, "confidence": score,
                           "bbox": [[float(x), float(y)] for x, y in box],
                           "fence_before": fence_before})
            fence_before = False
    if uncertain and not blocks:
        raise ValueError("uncertain_recognition")
    text = join_regions(blocks)
    if not text.strip() or len(text.encode()) > MAX_TEXT:
        raise ValueError("empty_recognition")
    return {"text": text, "engine": ENGINE, "model": "english_g2",
            "blocks": blocks, "inspection_status": "partial" if uncertain else "inspected"}


def main():
    # Preserve a dedicated protocol FD; native and Python library output goes to
    # the null device, never the protocol stream or logs containing user content.
    protocol = os.fdopen(os.dup(sys.stdout.fileno()), "wb", buffering=0)
    with open(os.devnull, "w") as null:
        os.dup2(null.fileno(), 1)
        os.dup2(null.fileno(), 2)
    engine = None
    engine_version = None
    while True:
        line = sys.stdin.buffer.readline(MAX_REQUEST + 1)
        if not line:
            return
        if len(line) > MAX_REQUEST or not line.endswith(b"\n"):
            return
        try:
            request = json.loads(line)
            data = base64.b64decode(request["data"], validate=True)
            from documents import extract_document
            filename=request.get("filename", "image.png")
            if not isinstance(filename,str) or len(filename)>255 or "/" in filename or "\\" in filename:
                raise ValueError("Invalid filename")
            enabled=request.get("ocr_enabled",True)
            if not isinstance(enabled,bool): raise ValueError("Invalid option")
            attempted = False

            def recognize(image):
                nonlocal engine, engine_version, attempted
                if not enabled: raise ValueError("ocr_disabled")
                attempted = True
                if engine is None:
                    try:
                        engine = create_engine()
                        engine_version = ENGINE_VERSION
                    except Exception:
                        raise ValueError("ocr_runtime_unavailable") from None
                return recognize_image(image,engine)
            output = extract_document(data,filename,recognize)
            output["engine"] = ENGINE
            output["ocr_attempted"] = attempted
            if attempted and engine_version:
                output["engine_version"] = engine_version
            encoded = json.dumps(output, separators=(",", ":"), allow_nan=False).encode() + b"\n"
            if len(encoded) > 2 * 1024 * 1024:
                raise ValueError("Result limit")
        except Exception:
            encoded = b'{"inspection_status":"failed"}\n'
        protocol.write(encoded)


if __name__ == "__main__":
    main()
