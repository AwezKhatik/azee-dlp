import { edmRules } from "./edm";
export type Row = Record<string, any>;
export type User = {
  id: string;
  username: string;
  role: "admin" | "analyst" | "viewer";
};
let accessToken = "";
export const setToken = (token: string) => {
  accessToken = token;
};
export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
  ) {
    super(message);
  }
}
async function responseError(response: Response, path: string): Promise<never> {
  let detail: unknown;
  try {
    detail = (await response.json()).detail;
  } catch {
    detail = response.statusText;
  }
  if (response.status === 401 && path !== "/auth/login")
    window.dispatchEvent(new Event("session-expired"));
  const message =
    typeof detail === "string"
      ? detail
      : Array.isArray(detail)
        ? detail
            .map(
              (x) =>
                `${(x.loc || []).filter((v: string) => v !== "body").join(".")}: ${x.msg || "Invalid value"}`,
            )
            .join("; ")
        : "Request failed";
  throw new ApiError(message, response.status);
}
export async function api<T = Row>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(`/api${path}`, {
    ...options,
    headers: {
      ...(options.body && !(options.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
      ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      ...options.headers,
    },
    credentials: "omit",
  });
  if (!response.ok) return responseError(response, path);
  if (response.status === 204) return undefined as T;
  return response.json();
}
export const send = <T = Row>(path: string, body: unknown, method = "POST") =>
  api<T>(path, { method, body: JSON.stringify(body) });
export async function downloadEndpointInstaller(config: {
  token: string;
  server_url: string;
  name: string;
  target?: "local" | "remote";
  include_ocr?: boolean;
}) {
  const path = "/endpoints/installer";
  const response = await fetch(`/api${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify(config),
    credentials: "omit",
    cache: "no-store",
  });
  if (!response.ok) return responseError(response, path);
  if (config.include_ocr && !response.headers.get("Content-Type")?.includes("application/zip")) {
    throw new Error("The server did not return the agent + OCR package. Refresh the dashboard and retry.");
  }
  const url = URL.createObjectURL(await response.blob());
  const anchor = document.createElement("a");
  try {
    anchor.href = url;
    anchor.download = config.include_ocr ? "Azee-DLP-Windows-Agent-OCR.zip" : "Azee-DLP-Connect.exe";
    document.body.appendChild(anchor);
    anchor.click();
  } finally {
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
export async function exportIncidents() {
  const response = await fetch("/api/reports/incidents.csv", {
    headers: { Authorization: `Bearer ${accessToken}` },
    credentials: "omit",
  });
  if (!response.ok)
    throw new Error(
      "Report export failed. Check your session and permissions.",
    );
  const url = URL.createObjectURL(await response.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = "azee-dlp-incidents.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const list = (value: unknown): Row[] =>
  Array.isArray(value) ? value : (value as Row)?.items || [];
export function split(value: string) {
  return value
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}
export const date = (value: unknown) =>
  value ? new Date(String(value)).toLocaleString() : "Not reported";
export const pretty = (value: unknown) => JSON.stringify(value, null, 2);
export function canEdit(role: User["role"]) {
  return role === "admin";
}
export function canInvestigate(role: User["role"]) {
  return role === "admin" || role === "analyst";
}
export const blankPolicy = (): Row => ({
  name: "",
  description: "",
  enabled: true,
  priority: 100,
  mode: "audit",
  action: "block",
  severity: "high",
  conditions: {
    detectors: [],
    match: "any",
    channels: [],
    destinations: [],
    excluded_destinations: [],
    users: [],
    excluded_users: [],
    groups: [],
    excluded_groups: [],
    applications: [],
    endpoint_ids: [],
    min_size_bytes: 0,
  },
  custom_patterns: [],
  keywords: [],
  fingerprints: [],
  edm_rules: [],
  protected_document_ids: [],
  idm_min_chars: 120,
});
export function policyPayload(policy: Row): Row {
  const result = { ...policy };
  result.edm_rules = edmRules(result.edm_rules || []);
  result.custom_patterns = (result.custom_patterns || []).map(
    (pattern: Row) => ({
      name: pattern.name,
      pattern: pattern.pattern,
      context_keywords: (pattern.context_keywords || [])
        .map((value: string) => value.trim())
        .filter(Boolean),
      context_distance: pattern.context_distance ?? 100,
      context_match: pattern.context_match ?? "any",
      context_direction: pattern.context_direction ?? "both",
      context_excluded_keywords: (pattern.context_excluded_keywords || []).map((value: string) => value.trim()).filter(Boolean),
      validator: pattern.validator ?? "none",
      min_matches: pattern.min_matches ?? 1,
      ...(pattern.source_definition_id
        ? {
            source_definition_id: pattern.source_definition_id,
            source_revision: pattern.source_revision,
          }
        : {}),
    }),
  );
  for (const key of ["keywords", "fingerprints", "keyword_exclusions"])
    result[key] = (result[key] || [])
      .map((v: string) => v.trim())
      .filter(Boolean);
  result.conditions = Object.fromEntries(
    Object.entries(result.conditions || {}).map(([key, value]) => [
      key,
      Array.isArray(value)
        ? value
            .map((v) => (typeof v === "string" ? v.trim() : v))
            .filter(Boolean)
        : value,
    ]),
  );
  return result;
}
