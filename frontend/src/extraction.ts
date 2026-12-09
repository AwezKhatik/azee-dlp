import type { Row } from "./api";

export function extractionFailureLabel(code: string): string {
  return ({
    ocr_disabled: "Image OCR is disabled on the computer that inspected this file.",
    ocr_runtime_unavailable: "The OCR runtime or models are unavailable on the computer that inspected this file.",
    ocr_client_unavailable: "The document OCR client is unavailable on the computer that inspected this file.",
    ocr_timeout: "OCR reached the inspection deadline.",
    timeout: "OCR reached the inspection deadline.",
    ocr_resource_limit: "OCR exceeded the worker memory limit.",
    ocr_input_limit: "The file exceeds the OCR input limit or is empty.",
    ocr_worker_busy: "The OCR worker could not accept the request in time.",
    unsupported_format: "This document format could not be inspected.",
    uncertain_recognition: "Low-confidence OCR text was excluded from classification.",
    empty_recognition: "OCR could not reliably read text in this content.",
    failure_limit: "Additional inspection failures were omitted from this report.",
    extraction_failed: "Content extraction failed. Check OCR setup, file integrity and inspection limits on the computer that inspected this file.",
  } as Record<string, string>)[code] || code;
}

export function ocrAttemptLabel(report: Row): string {
  if (report.ocr_attempted === false) {
    return report.inspection_status === "inspected" ? "OCR not required" : "OCR did not run";
  }
  if (report.ocr_attempted !== true) return "OCR attempt not reported";
  return ["OCR attempted", [report.engine, report.engine_version].filter(Boolean).join(" ")]
    .filter(Boolean).join(" · ");
}

export function scanLabel(status?: string, inspection?: string): string {
  if (inspection === "partial" || status === "partial") return "Partially scanned";
  if (inspection === "failed" || status === "failed") return "Failed / unscannable";
  if (status === "scanned_findings") return "Scanned — findings";
  if (status === "scanned_no_findings") return "Scanned — no findings";
  return inspection === "inspected" ? "Scanned" : "Scan not reported";
}

export function sourceLabel(source: Row = {}): string {
  return [
    source.page != null ? `Page ${source.page}` : "",
    source.slide != null ? `Slide ${source.slide}` : "",
    source.frame != null ? `Frame ${source.frame}` : "",
    source.part || "",
    source.object != null ? `Object ${source.object}` : "",
  ].filter(Boolean).join(" · ") || "File";
}

export function ocrSettingsPayload(status: Row, changes: Row = {}): Row {
  return {
    enabled: Boolean(status.enabled),
    inspection_failure_mode: status.inspection_failure_mode ?? "closed",
    inspection_failure_max_risk: status.inspection_failure_max_risk ?? 25,
    ...changes,
  };
}
