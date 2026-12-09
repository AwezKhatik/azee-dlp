import { describe, expect, it } from "vitest";
import {
  dictionaryDraftPayload,
  dictionaryEntries,
  dictionaryMatchCount,
  dictionaryTestPayload,
  defaultDictionaryOptions,
} from "./dictionaryManagerModel";

describe("Dictionary Manager contracts", () => {
  it("preserves literal phrases and reports case-insensitive duplicate entries", () => {
    expect(
      dictionaryEntries(" API key \napi KEY\nConfidential, internal\n"),
    ).toEqual({
      entries: ["API key", "Confidential, internal"],
      duplicates: 1,
      issues: [],
    });
    expect(
      dictionaryEntries(
        Array.from({ length: 101 }, (_, i) => String(i)).join("\n"),
      ).issues,
    ).not.toHaveLength(0);
  });
  it("uses backward-compatible built-in updates and custom dictionary metadata", () => {
    expect(
      dictionaryDraftPayload({ id: "pii", name: "Fixed", text: "SSN\nSSN" }, 3),
    ).toEqual({ revision: 3, keywords: ["SSN"] });
    expect(
      dictionaryDraftPayload(
        {
          name: " Custom ",
          category: " Corporate ",
          description: "d",
          text: "Secret",
          enabled: false,
        },
        4,
      ),
    ).toEqual({
      revision: 4,
      keywords: ["Secret"],
      name: "Custom",
      category: "Corporate",
      description: "d",
      enabled: false,
    });
    expect(() =>
      dictionaryDraftPayload({ name: "", text: "Secret" }, 4),
    ).toThrow();
  });
  it("tests using the existing server keyword engine with real supported settings", () => {
    const payload = dictionaryTestPayload(["secret phrase"], "synthetic", {
      match: "whole_term",
      exclusions: "Example",
      distance: 50,
    });
    expect(payload.policy.keyword_match).toBe("whole_term");
    expect(payload.policy.keyword_exclusions).toEqual(["Example"]);
    expect(payload.policy.keyword_exclusion_distance).toBe(50);
    expect(payload.policy.mode).toBe("audit");
    expect(
      dictionaryMatchCount({
        findings: [
          { detector: "keyword", count: 3 },
          { detector: "custom", count: 8 },
        ],
      }),
    ).toBe(3);
  });
  it("rejects unsafe test budgets and invalid exclusion distances before requests", () => {
    expect(() =>
      dictionaryTestPayload([], "sample", defaultDictionaryOptions()),
    ).toThrow();
    expect(() =>
      dictionaryTestPayload(
        ["term"],
        "é".repeat(9000),
        defaultDictionaryOptions(),
      ),
    ).toThrow();
    expect(() =>
      dictionaryTestPayload(["term"], "sample", {
        ...defaultDictionaryOptions(),
        distance: -1,
      }),
    ).toThrow();
  });
});

