import { describe, expect, it, vi, afterEach } from "vitest";
import { protectedDocumentMetadata, protectedDocumentUpload, toggleProtectedReference } from "./idm";
import { api, blankPolicy, policyPayload, setToken } from "./api";

afterEach(() => { setToken(""); vi.unstubAllGlobals(); });
describe("protected document administration", () => {
  it("preserves the expected version while excluding index details from edits", () => {
    expect(protectedDocumentMetadata({ version: 7, name: " Falcon ", classification: " Restricted ", owner: " Engineering ", enabled: false, file_sha256: "private", fingerprint_count: 99 })).toEqual({ version: 7, name: "Falcon", classification: "Restricted", owner: "Engineering", enabled: false });
  });
  it("sends replacement bytes and concurrency version without resetting metadata", () => {
    const file = new File(["synthetic reference"], "reference.txt");
    const body = protectedDocumentUpload({ version: 7, name: "Falcon", classification: "Restricted" }, file, true);
    expect(body.get("version")).toBe("7");
    expect(body.get("file")).toBe(file);
    expect(body.has("name")).toBe(false);
  });
  it("lets the browser set the multipart boundary and retains authentication", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ id: "reference-1" })));
    vi.stubGlobal("fetch", fetcher);
    setToken("test-session");
    const body = protectedDocumentUpload({ name: "Falcon", classification: "Restricted" }, new File(["synthetic"], "reference.txt"));
    await api("/protected-documents", { method: "POST", body });
    expect(fetcher.mock.calls[0][1].headers).toEqual({ Authorization: "Bearer test-session" });
    expect(fetcher.mock.calls[0][1].body).toBe(body);
  });
  it("preserves unavailable links and configured thresholds on policy save", () => {
    const selected = toggleProtectedReference(["unavailable-reference", "selected"], "new");
    const payload = policyPayload({ ...blankPolicy(), protected_document_ids: selected, idm_min_chars: 160 });
    expect(payload.protected_document_ids).toEqual(["unavailable-reference", "selected", "new"]);
    expect(payload.idm_min_chars).toBe(160);
    expect(toggleProtectedReference(selected, "selected")).toEqual(["unavailable-reference", "new"]);
    expect(blankPolicy().idm_min_chars).toBe(120);
  });
});
