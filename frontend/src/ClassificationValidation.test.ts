import { describe, expect, it } from "vitest";
import { validationChannels, validationFilePayload, validationPolicy, validationResultStatus } from "./ClassificationValidation";
import type { ValidationCatalogs, ValidationSelection } from "./ClassificationValidation";
const selection: ValidationSelection = { method: "policy", selectedId: "", keywordMatch: "whole_term", pattern: "", validator: "none", context: "", exclusions: "", minMatches: 1, distance: 100, direction: "both", contextMatch: "any", primaryField: "", supportingFields: [], minSupporting: 0, proximity: 100, minChars: 120 };
const catalogs: ValidationCatalogs = { policies: [{ id: "p", name: "Explicit policy", enabled: true, action: "block", mode: "enforce", conditions: { channels: ["discovery"] } }], categories: [{ id: "category", keywords: ["secret"], definitions: [{ id: "definition", source_revision: 4, name: "ID", pattern: "EMP", enabled: true, linked_policy_count: 5 }] }], datasets: [{ id: "dataset", enabled: true, schema: [{ name: "Name" }, { name: "Account" }] }], documents: [{ id: "document", enabled: true, sha256: "a".repeat(64) }], detectors: [{ id: "payment_card" }] };
describe("unified classification validation contracts", () => {
  it("requires explicit policy selection instead of silently choosing the first policy", () => {
    expect(() => validationPolicy(selection, catalogs)).toThrow("Select a saved policy");
    expect(validationPolicy({ ...selection, selectedId: "p" }, catalogs)).toMatchObject({ name: "Explicit policy", action: "block", conditions: { channels: ["discovery"] } });
    expect(() => validationPolicy({ ...selection, selectedId: "p" }, { ...catalogs, policies: [{ ...catalogs.policies[0], exact_match_count: 1 }] })).toThrow("write-only");
  });
  it("uses stable shared definition references and strips catalog metadata", () => {
    const policy = validationPolicy({ ...selection, method: "definition", selectedId: "definition" }, catalogs);
    expect(policy.custom_patterns[0]).toMatchObject({ source_definition_id: "definition", source_revision: 4, pattern: "EMP" });
    expect(policy.custom_patterns[0].linked_policy_count).toBeUndefined();
    expect(policy.mode).toBe("audit");
  });
  it("preserves record-aware EDM combinations and rejects invalid supporting fields", () => {
    const edm = { ...selection, method: "edm" as const, selectedId: "dataset", primaryField: "Account", supportingFields: ["Name"], minSupporting: 1 };
    expect(validationPolicy(edm, catalogs).edm_rules[0]).toMatchObject({ primary_field: "Account", supporting_fields: ["Name"], min_supporting_fields: 1 });
    expect(() => validationPolicy({ ...edm, supportingFields: ["Account"] }, catalogs)).toThrow();
  });
  it("tests dictionary semantics and both fingerprint mechanisms without a second engine", () => {
    expect(validationPolicy({ ...selection, method: "dictionary", selectedId: "category", exclusions: "example" }, catalogs)).toMatchObject({ keywords: ["secret"], keyword_match: "whole_term", keyword_exclusions: ["example"] });
    expect(validationPolicy({ ...selection, method: "idm", selectedId: "document" }, catalogs)).toMatchObject({ protected_document_ids: ["document"], fingerprints: ["a".repeat(64)] });
  });
  it("does not describe missing or failed coverage as clean", () => {
    expect(validationResultStatus({ matched: false, inspection_complete: false })).toContain("Incomplete");
    expect(validationResultStatus({ matched: false })).toContain("Incomplete");
    expect(validationResultStatus({ matched: false, inspection_complete: true, scan_status: "failed" })).toContain("Incomplete");
    expect(validationResultStatus({ matched: false, inspection_complete: true })).toContain("no matching");
  });
  it("uploads a bounded file with real channel, policy and context rather than an event", () => {
    const file = new File(["synthetic"], "renamed.bin");
    const body = validationFilePayload(file, { name: "test" }, "discovery", { username: "synthetic" });
    expect(body.get("channel")).toBe("discovery");
    expect(JSON.parse(String(body.get("context")))).toEqual({ username: "synthetic" });
    expect(() => validationFilePayload(file, {}, "browser_upload", {})).toThrow();
    expect(validationChannels).toEqual(["managed_transfer", "file_watch", "discovery", "upload_gateway"]);
  });
});
