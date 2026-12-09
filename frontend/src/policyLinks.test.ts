import { describe, expect, it } from "vitest";
import { blankPolicy, policyPayload } from "./api";

describe("classification policy link payload", () => {
  it("preserves linkage while excluding catalog presentation metadata", () => {
    const result = policyPayload({ ...blankPolicy(), custom_patterns: [{
      name: "Employee ID", pattern: "EMP-[0-9]+", source_definition_id: "employee_id",
      source_revision: 3, catalog_id: "CORP-005", description: "Library description",
    }] });
    expect(result.custom_patterns[0].source_definition_id).toBe("employee_id");
    expect(result.custom_patterns[0].source_revision).toBe(3);
    expect(result.custom_patterns[0]).not.toHaveProperty("catalog_id");
    expect(result.custom_patterns[0]).not.toHaveProperty("description");
  });

  it("does not turn an unlinked custom rule into a linked one", () => {
    const result = policyPayload({ ...blankPolicy(), custom_patterns: [{ name: "Custom", pattern: "abc", source_revision: 3 }] });
    expect(result.custom_patterns[0]).not.toHaveProperty("source_definition_id");
    expect(result.custom_patterns[0]).not.toHaveProperty("source_revision");
  });
});
