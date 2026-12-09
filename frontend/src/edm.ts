import type { Row } from "./api";

export function edmMetadata(dataset: Row): Row {
  return { version: dataset.version, name: dataset.name.trim(), classification: dataset.classification.trim(), owner: (dataset.owner || "").trim(), enabled: !!dataset.enabled };
}
export function edmUpload(dataset: Row, file: File, replacing = false): FormData {
  const body = new FormData();
  body.append("file", file);
  if (replacing) body.append("version", String(dataset.version));
  else {
    body.append("name", dataset.name.trim());
    body.append("classification", dataset.classification.trim());
    body.append("owner", (dataset.owner || "").trim());
  }
  if (dataset.schema?.length) body.append("schema", JSON.stringify(dataset.schema.map((field: Row) => ({
    name: field.name, normalizer: field.normalizer, ...(field.unique ? { unique: true } : {}),
  }))));
  return body;
}
export function edmRules(rules: Row[]): Row[] {
  return rules.map(rule => ({ dataset_id: rule.dataset_id, primary_field: rule.primary_field, supporting_fields: [...(rule.supporting_fields || [])], min_supporting_fields: rule.min_supporting_fields ?? 1, proximity: rule.proximity ?? 100 }));
}
