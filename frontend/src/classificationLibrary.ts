import type { Row } from "./api";

export const MAX_CUSTOM_PATTERNS = 20;
export function definitionUpdatePayload(revision: number, definition: Row) {
  return { revision, definition: {
    name: definition.name.trim(), description: definition.description.trim(),
    pattern: definition.pattern,
    context_keywords: (definition.context_keywords || []).map((v: string) => v.trim()).filter(Boolean),
    context_distance: Number(definition.context_distance ?? 100),
    context_match: definition.context_match ?? "any",
    context_direction: definition.context_direction ?? "both",
    context_excluded_keywords: (definition.context_excluded_keywords || []).map((v: string) => v.trim()).filter(Boolean),
    validator: definition.validator ?? "none", min_matches: Number(definition.min_matches ?? 1),
  } };
}
export function categoryUpdatePayload(revision: number, keywords: string) {
  return { revision, keywords: [...new Set(keywords.split("\n").map(v => v.trim()).filter(Boolean))] };
}
function behaviorKey(definition: Row) {
  return JSON.stringify([
    definition.pattern,
    definition.validator ?? "none",
    [...new Set((definition.context_keywords || []).map((term: string) => term.trim().toLowerCase()).filter(Boolean))].sort(),
    definition.context_distance ?? 100,
    definition.context_match ?? "any",
    definition.context_direction ?? "both",
    [...new Set((definition.context_excluded_keywords || []).map((term: string) => term.trim().normalize("NFC").toLowerCase()).filter(Boolean))].sort(),
    definition.min_matches ?? 1,
  ]);
}
export function filterDefinitions(definitions: Row[], query: string) {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return definitions.filter((definition) => {
    const text = [definition.catalog_id, definition.name, definition.description]
      .filter(Boolean).join(" ").toLowerCase();
    return terms.every((term) => text.includes(term));
  });
}

export function importDefinitions(existing: Row[], definitions: Row[]) {
  const patterns = [...existing];
  let added = 0,
    duplicates = 0,
    limited = 0;
  for (const definition of definitions) {
    if (
      patterns.some(
        (p) =>
          p.name.trim().toLowerCase() ===
            definition.name.trim().toLowerCase() ||
          behaviorKey(p) === behaviorKey(definition),
      )
    ) {
      duplicates++;
      continue;
    }
    if (patterns.length >= MAX_CUSTOM_PATTERNS) {
      limited++;
      continue;
    }
    patterns.push({
      ...(definition.id ? { source_definition_id: definition.id, source_revision: definition.source_revision ?? 0 } : {}),
      name: definition.name,
      pattern: definition.pattern,
      validator: definition.validator ?? "none",
      context_keywords: [...(definition.context_keywords || [])],
      context_distance: definition.context_distance ?? 100,
      context_match: definition.context_match ?? "any",
      context_direction: definition.context_direction ?? "both",
      context_excluded_keywords: [...(definition.context_excluded_keywords || [])],
      min_matches: definition.min_matches ?? 1,
    });
    added++;
  }
  return { patterns, added, duplicates, limited };
}

export function appendKeywords(existing: string[], additions: string[]) {
  const result = [...existing];
  const seen = new Set(existing.map((v) => v.trim().toLowerCase()));
  for (const value of additions) {
    const trimmed = value.trim();
    if (trimmed && !seen.has(trimmed.toLowerCase()) && result.filter((v) => v.trim()).length < 100) {
      result.push(trimmed);
      seen.add(trimmed.toLowerCase());
    }
  }
  return result;
}
