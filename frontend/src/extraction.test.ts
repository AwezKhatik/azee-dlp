import { describe, expect, it } from "vitest";
import { extractionFailureLabel, ocrAttemptLabel, ocrSettingsPayload, scanLabel, sourceLabel } from "./extraction";

describe("document scan presentation", () => {
  it("does not label incomplete extraction clean even if an old decision says no findings", () => {
    expect(scanLabel("scanned_no_findings", "partial")).toBe("Partially scanned");
    expect(scanLabel("scanned_no_findings", "failed")).toBe("Failed / unscannable");
    expect(scanLabel(undefined, undefined)).toBe("Scan not reported");
  });
  it("distinguishes complete findings and no findings", () => {
    expect(scanLabel("scanned_findings", "inspected")).toBe("Scanned — findings");
    expect(scanLabel("scanned_no_findings", "inspected")).toBe("Scanned — no findings");
  });
  it("explains OCR timeouts, runtime failures and excluded low-confidence text", () => {
    expect(extractionFailureLabel("ocr_timeout")).toMatch(/deadline/);
    expect(extractionFailureLabel("ocr_runtime_unavailable")).toMatch(/runtime or models/);
    expect(extractionFailureLabel("uncertain_recognition")).toMatch(/Low-confidence/);
  });
  it("distinguishes OCR attempts, native extraction and missing OCR metadata", () => {
    expect(ocrAttemptLabel({ocr_attempted: true, engine: "EasyOCR", engine_version: "1.7.2"}))
      .toBe("OCR attempted · EasyOCR 1.7.2");
    expect(ocrAttemptLabel({ocr_attempted: false, inspection_status: "inspected"})).toBe("OCR not required");
    expect(ocrAttemptLabel({ocr_attempted: false, inspection_status: "failed"})).toBe("OCR did not run");
    expect(ocrAttemptLabel({})).toBe("OCR attempt not reported");
  });
  it("keeps source page and frame references", () => {
    expect(sourceLabel({page: 3, frame: 2, object: "image1"})).toBe("Page 3 · Frame 2 · Object image1");
  });
  it("a toggle does not silently reset risk policy, including a zero threshold", () => {
    expect(ocrSettingsPayload({enabled: true, inspection_failure_mode: "open", inspection_failure_max_risk: 0}, {enabled: false}))
      .toEqual({enabled: false, inspection_failure_mode: "open", inspection_failure_max_risk: 0});
  });
});
