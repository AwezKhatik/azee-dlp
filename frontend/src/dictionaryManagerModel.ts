import type { Row } from "./api";

export type DictionaryOptions = {
  match: "substring" | "whole_term";
  exclusions: string;
  distance: number;
};
export const defaultDictionaryOptions = (): DictionaryOptions => ({
  match: "whole_term",
  exclusions: "",
  distance: 100,
});
export function dictionaryEntries(text: string) {
  const lines = text
    .split(/\r?\n/)
    .map((value) => value.trim())
    .filter(Boolean);
  const entries: string[] = [];
  const seen = new Set<string>();
  let duplicates = 0;
  for (const line of lines) {
    const key = line.normalize("NFC").toLowerCase();
    if (seen.has(key)) {
      duplicates++;
      continue;
    }
    seen.add(key);
    entries.push(line);
  }
  const issues: string[] = [];
  if (entries.length > 100) issues.push("Use no more than 100 unique entries.");
  if (entries.some((value) => value.length > 256))
    issues.push("Each entry supports up to 256 characters.");
  return { entries, duplicates, issues };
}
export function dictionaryDraftPayload(draft: Row, revision: number) {
  const parsed = dictionaryEntries(draft.text || "");
  if (parsed.issues.length) throw new Error(parsed.issues.join(" "));
  if (!draft.id || draft.is_custom) {
    if (!draft.name?.trim() || draft.name.trim().length > 100)
      throw new Error("Enter a dictionary name of 1–100 characters.");
    if ((draft.description || "").length > 2000)
      throw new Error("Keep the description within 2,000 characters.");
    if (!draft.category?.trim() || draft.category.trim().length > 100)
      throw new Error("Enter a category of 1–100 characters.");
  }
  return {
    revision,
    keywords: parsed.entries,
    ...(!draft.id || draft.is_custom
      ? {
          name: draft.name.trim(),
          description: (draft.description || "").trim(),
          category: draft.category.trim(),
          enabled: draft.enabled !== false,
        }
      : {}),
  };
}
export function dictionaryTestPayload(
  entries: string[],
  text: string,
  options: DictionaryOptions,
) {
  const parsed = dictionaryEntries(entries.join("\n"));
  const excluded = dictionaryEntries(options.exclusions);
  if (!parsed.entries.length)
    throw new Error("Add at least one dictionary entry before testing.");
  if (parsed.issues.length || excluded.issues.length)
    throw new Error([...parsed.issues, ...excluded.issues].join(" "));
  if (!text.trim()) throw new Error("Enter synthetic sample text to test.");
  if (new TextEncoder().encode(text).length > 16 * 1024)
    throw new Error("Dictionary samples support up to 16 KiB of UTF-8 text.");
  if (
    !Number.isInteger(options.distance) ||
    options.distance < 0 ||
    options.distance > 1000
  )
    throw new Error("Exclusion distance must be an integer from 0 to 1,000.");
  return {
    policy: {
      name: "Dictionary validation",
      mode: "audit",
      action: "audit",
      enabled: true,
      keywords: parsed.entries,
      keyword_match: options.match,
      keyword_exclusions: excluded.entries,
      keyword_exclusion_distance: options.distance,
      conditions: { match: "any", channels: [] },
    },
    text,
    filename: "dictionary-simulation.txt",
    channel: "managed_transfer",
  };
}
export function dictionaryMatchCount(result: Row) {
  return (result.findings || [])
    .filter((finding: Row) => finding.detector === "keyword")
    .reduce((sum: number, finding: Row) => sum + Number(finding.count || 0), 0);
}
