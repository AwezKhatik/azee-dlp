import { describe, it, expect } from "vitest";
import { importDefinitions, appendKeywords, filterDefinitions, definitionUpdatePayload, categoryUpdatePayload } from "./classificationLibrary";
import { policyPayload } from "./api";

const definition = {
  id: "employee",
  catalog_id: "CORP-005",
  name: "Employee ID",
  description: "Candidate",
  pattern: "EMP-[0-9]+",
  validator: "none",
  context_keywords: ["employee"],
  context_distance: 40,
  min_matches: 2,
};
describe("classification library imports", () => {
  it("searches catalog IDs, names and descriptions without changing definitions", () => {
    const definitions = [definition, { id: "legacy", name: "Legacy card", description: "Payment information" }];
    expect(filterDefinitions(definitions, " corp-005 ")).toEqual([definition]);
    expect(filterDefinitions(definitions, "employee candidate")).toEqual([definition]);
    expect(filterDefinitions(definitions, "payment")).toEqual([definitions[1]]);
    expect(filterDefinitions(definitions, "unknown")).toEqual([]);
    expect(filterDefinitions(definitions, "  ")).toEqual(definitions);
  });
  it("never imports keywords beyond the 100 nonempty keyword limit", () => {
    const existing = [...Array.from({ length: 99 }, (_, i) => `existing${i}`), ""];
    const result = appendKeywords(existing, ["one", "two"]);
    expect(result.filter((v) => v.trim())).toHaveLength(100);
    expect(result).toContain("one");
    expect(result).not.toContain("two");
  });
  it("copies linked defaults without display metadata", () => {
    const result = importDefinitions([], [definition]);
    expect(result.added).toBe(1);
    expect(result.patterns[0]).toEqual({
      source_definition_id: "employee", source_revision: 0,
      name: definition.name,
      pattern: definition.pattern,
      validator: "none",
      context_keywords: ["employee"],
      context_distance: 40,
      context_match: "any", context_direction: "both", context_excluded_keywords: [],
      min_matches: 2,
    });
    result.patterns[0].context_keywords.push("staff");
    expect(definition.context_keywords).toEqual(["employee"]);
  });
  it("whitelists definition edits and retains the optimistic revision", () => {
    expect(definitionUpdatePayload(3, { ...definition, name: " Employee ID ", context_keywords: [" employee ", ""], linked_policy_count: 4 })).toEqual({
      revision: 3, definition: { name: "Employee ID", description: "Candidate", pattern: definition.pattern, validator: "none", context_keywords: ["employee"], context_distance: 40, context_match: "any", context_direction: "both", context_excluded_keywords: [], min_matches: 2 },
    });
    expect(categoryUpdatePayload(4, " SSN\n\nDOB\nSSN ")).toEqual({ revision: 4, keywords: ["SSN", "DOB"] });
  });
  it("preserves source revisions for linked imports and leaves manual rules unlinked", () => {
    const linked = importDefinitions([], [{ ...definition, source_revision: 7 }]).patterns[0];
    expect(linked.source_definition_id).toBe("employee");
    expect(linked.source_revision).toBe(7);
    const manual = importDefinitions([], [{ name: "Manual", pattern: "manual" }]).patterns[0];
    expect(manual).not.toHaveProperty("source_definition_id");
  });
  it("skips names and expressions already present without changing edited settings", () => {
    const existing = { ...definition, name: " employee id ", min_matches: 5 };
    const result = importDefinitions(
      [existing],
      [definition, { ...existing, name: "Another name" }],
    );
    expect(result.added).toBe(0);
    expect(result.duplicates).toBe(2);
    expect(result.patterns).toEqual([existing]);
  });
  it("imports a category only up to the 20 pattern limit", () => {
    const existing = Array.from({ length: 19 }, (_, i) => ({
      name: `old ${i}`,
      pattern: `old${i}`,
    }));
    const result = importDefinitions(existing, [
      definition,
      { ...definition, name: "Second", pattern: "SECOND" },
    ]);
    expect(result.patterns).toHaveLength(20);
    expect(result.added).toBe(1);
    expect(result.limited).toBe(1);
    expect(existing).toHaveLength(19);
  });
  it("allows identical expressions with different classification behavior", () => {
    const ssn = { name: "Compact SSN", pattern: "[0-9]{9}", validator: "ssn", context_keywords: ["SSN"] };
    const routing = { name: "Routing number", pattern: ssn.pattern, validator: "none", context_keywords: ["routing"] };
    const result = importDefinitions([ssn], [routing]);
    expect(result.added).toBe(1);
    expect(result.patterns).toHaveLength(2);
    expect(importDefinitions([routing], [{ ...routing, name: "Alias", context_keywords: ["ROUTING", "routing"] }]).duplicates).toBe(1);
    expect(importDefinitions([ssn], [{ ...ssn, name: " SSN variation ", context_distance: 40 }]).added).toBe(1);
    expect(importDefinitions([ssn], [{ ...ssn, name: "Other minimum", min_matches: 2 }]).added).toBe(1);
    expect(importDefinitions([ssn], [{ ...routing, name: "Compact SSN" }]).duplicates).toBe(1);
  });
  it("appends trimmed unique dictionary terms preserving existing entries", () => {
    expect(
      appendKeywords([" SSN ", "Existing"], ["ssn", " DOB ", "dob", ""]),
    ).toEqual([" SSN ", "Existing", "DOB"]);
  });
  it("never sends catalog identifiers or descriptions to policy APIs", () => {
    const body = policyPayload({ custom_patterns: [definition] });
    expect(body.custom_patterns[0]).not.toHaveProperty("id");
    expect(body.custom_patterns[0]).not.toHaveProperty("catalog_id");
    expect(body.custom_patterns[0]).not.toHaveProperty("description");
  });
});

describe("advanced classification context", () => {
  it("preserves controls on import and edit", () => {
    const source = { ...definition, context_match: "all", context_direction: "before", context_excluded_keywords: ["sample"] };
    const imported = importDefinitions([], [source]).patterns[0];
    expect(imported.context_match).toBe("all");
    expect(imported.context_direction).toBe("before");
    expect(imported.context_excluded_keywords).toEqual(["sample"]);
    expect(definitionUpdatePayload(2, source).definition.context_match).toBe("all");
    imported.context_excluded_keywords.push("test");
    expect(source.context_excluded_keywords).toEqual(["sample"]);
  });
  it("distinguishes behavior with different controls", () => {
    const existing = [{ ...definition, name: "First" }];
    expect(importDefinitions(existing, [{ ...definition, name: "Second", context_match: "all" }]).added).toBe(1);
    expect(importDefinitions(existing, [{ ...definition, name: "Second", context_match: "any", context_direction: "both", context_excluded_keywords: [] }]).duplicates).toBe(1);
  });
});
