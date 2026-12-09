import { describe, expect, it } from "vitest";
import { classifierDefinition, classifierTestOutcome, classifierTestPayload, literalDictionaryPattern } from "./ClassifierWizard";
import type { ClassifierDraft } from "./ClassifierWizard";

const draft: ClassifierDraft = { name: "Employee identifier", description: "Synthetic identifiers", categoryId: "corporate", method: "pattern",
  pattern: "\\bEMP-[0-9]{6}\\b", dictionaryEntries: "", validator: "none", minMatches: 1,
  context: "Employee\nEmployee", exclusions: "example", distance: 100, direction: "both", contextMatch: "any" };

describe("classifier creation workflow contracts", () => {
  it("serializes supported classifier conditions without an enforcement policy", () => {
    expect(classifierDefinition(draft)).toMatchObject({ name: "Employee identifier", context_keywords: ["Employee"], context_excluded_keywords: ["example"], min_matches: 1 });
    const payload = classifierTestPayload(classifierDefinition(draft), "EMP-123456");
    expect(payload.policy.mode).toBe("audit");
    expect(payload.policy.action).toBe("audit");
    expect(payload.policy.custom_patterns[0].source_definition_id).toBeUndefined();
  });
  it("escapes dictionary entries as literal alternatives and respects existing pattern bounds", () => {
    expect(literalDictionaryPattern("Project (A)\napi.key\nProject (A)")).toBe("(?:Project \\(A\\)|api\\.key)");
    expect(classifierDefinition({ ...draft, method: "dictionary", dictionaryEntries: "sample", validator: "ssn" }).validator).toBe("none");
    expect(() => classifierDefinition({ ...draft, method: "dictionary", dictionaryEntries: "x".repeat(257) })).toThrow("256");
  });
  it("rejects invalid thresholds, context and absent examples before requests", () => {
    expect(() => classifierDefinition({ ...draft, minMatches: 0 })).toThrow();
    expect(() => classifierDefinition({ ...draft, distance: 1.5 })).toThrow();
    expect(() => classifierDefinition({ ...draft, context: "x".repeat(81) })).toThrow();
    expect(() => classifierTestPayload(classifierDefinition(draft), " ")).toThrow();
  });
  it("never counts failed or incomplete inspection as a passed negative test", () => {
    expect(classifierTestOutcome({ matched: false, inspection_complete: false }, false)).toBe(false);
    expect(classifierTestOutcome({ matched: false, scan_status: "failed" }, false)).toBe(false);
    expect(classifierTestOutcome({ error: "failed" }, false)).toBe(false);
    expect(classifierTestOutcome({ matched: false, action: "allow", inspection_complete: true }, false)).toBe(true);
    expect(classifierTestOutcome({ matched: true, action: "audit" }, false)).toBe(false);
  });
});
