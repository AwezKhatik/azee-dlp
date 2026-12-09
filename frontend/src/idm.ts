import type { Row } from "./api";

export function protectedDocumentMetadata(document: Row): Row {
  return { version: document.version, name: document.name.trim(), classification: document.classification.trim(), owner: (document.owner || "").trim(), enabled: !!document.enabled };
}

export function protectedDocumentUpload(document: Row, file: File, replacing = false): FormData {
  const body = new FormData();
  body.append("file", file);
  if (replacing) body.append("version", String(document.version));
  else {
    body.append("name", document.name.trim());
    body.append("classification", document.classification.trim());
    body.append("owner", (document.owner || "").trim());
  }
  return body;
}

export function toggleProtectedReference(ids: string[], id: string): string[] {
  return ids.includes(id) ? ids.filter(value => value !== id) : [...ids, id];
}
