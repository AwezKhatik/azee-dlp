"""Convert transient worker output into text and privacy-safe event metadata."""
import re


def report_for_event(report):
    text = report.get("text", "")
    segments = []
    for index, segment in enumerate(report.get("segments", [])):
        source = {k: v for k, v in segment.get("source", {}).items() if k in {"page", "slide", "frame", "part", "object"}}
        segments.append({"id": str(segment.get("id", index)), "method": segment["method"], "source": source,
                         "start": segment.get("start", 0), "end": segment.get("end", 0),
                         **({"bbox": segment["bbox"]} if segment.get("bbox") is not None else {}),
                         **({"confidence": segment["confidence"]} if segment.get("confidence") is not None else {})})
    methods = {s["method"] for s in segments}
    metadata = {"method": "mixed" if len(methods) > 1 else next(iter(methods), "ocr"),
                "engine": "PaddleOCR" if report.get("engine") == "PaddleOCR" else "EasyOCR", "file_type": report.get("file_type", "unknown"),
                "inspection_status": report["inspection_status"], "coverage": report.get("coverage", {}),
                "segments": segments, "failures": []}
    if isinstance(report.get("ocr_attempted"), bool):
        metadata["ocr_attempted"] = report["ocr_attempted"]
    version = report.get("engine_version")
    if isinstance(version, str) and re.fullmatch(r"[0-9][a-zA-Z0-9.+-]{0,31}", version):
        metadata["engine_version"] = version
    for failure in report.get("failures", []):
        code = failure.get("code", "inspection_failed")
        metadata["failures"].append({"code": code if re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", code) else "inspection_failed",
                                     "source": {k: v for k, v in failure.get("source", {}).items() if k in {"page", "slide", "frame", "part", "object"}}})
    return text, metadata
