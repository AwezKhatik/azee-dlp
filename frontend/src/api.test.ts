import { describe, it, expect, vi, afterEach } from "vitest";
import {
  canEdit,
  canInvestigate,
  blankPolicy,
  list,
  split,
  api,
  setToken,
  send,
  policyPayload,
  downloadEndpointInstaller,
} from "./api";
afterEach(() => {
  setToken("");
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
describe("Windows endpoint connector download", () => {
  const config = {
    token: "single-use-example",
    server_url: "https://dlp.example.com",
    name: "Authorized workstation",
  };
  function downloadStubs() {
    const anchor = { href: "", download: "", click: vi.fn(), remove: vi.fn() };
    const appendChild = vi.fn();
    const createObjectURL = vi.fn().mockReturnValue("blob:private-connector");
    const revokeObjectURL = vi.fn();
    vi.stubGlobal("document", {
      createElement: vi.fn().mockReturnValue(anchor),
      body: { appendChild },
    });
    vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
    return { anchor, appendChild, createObjectURL, revokeObjectURL };
  }
  it("sends the token in an authenticated uncached POST and downloads the binary", async () => {
    vi.useFakeTimers();
    const stubs = downloadStubs();
    const fetcher = vi.fn().mockResolvedValue(
      new Response(new Uint8Array([77, 90]), {
        headers: { "Content-Type": "application/octet-stream" },
      }),
    );
    vi.stubGlobal("fetch", fetcher);
    setToken("admin-session");
    await downloadEndpointInstaller(config);
    expect(fetcher).toHaveBeenCalledWith("/api/endpoints/installer", {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer admin-session",
      },
      body: JSON.stringify(config),
    });
    expect(stubs.createObjectURL.mock.calls[0][0]).toBeInstanceOf(Blob);
    expect(stubs.anchor.href).toBe("blob:private-connector");
    expect(stubs.anchor.download).toBe("Azee-DLP-Connect.exe");
    expect(stubs.appendChild).toHaveBeenCalledWith(stubs.anchor);
    expect(stubs.anchor.click).toHaveBeenCalledOnce();
    expect(stubs.anchor.remove).toHaveBeenCalledOnce();
    vi.runAllTimers();
    expect(stubs.revokeObjectURL).toHaveBeenCalledWith(
      "blob:private-connector",
    );
  });
  it("downloads the combined OCR package as a ZIP", async () => {
    vi.useFakeTimers();
    const stubs = downloadStubs();
    const fetcher = vi.fn().mockResolvedValue(new Response(new Uint8Array([80, 75]), { headers: { "Content-Type": "application/zip" } }));
    vi.stubGlobal("fetch", fetcher);
    await downloadEndpointInstaller({ ...config, include_ocr: true });
    expect(JSON.parse(fetcher.mock.calls[0][1].body).include_ocr).toBe(true);
    expect(stubs.anchor.download).toBe("Azee-DLP-Windows-Agent-OCR.zip");
    vi.runAllTimers();
  });
  it("does not silently save an EXE when the OCR bundle was requested", async () => {
    const stubs = downloadStubs();
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(new Uint8Array([77, 90]), { headers: { "Content-Type": "application/octet-stream" } })));
    await expect(downloadEndpointInstaller({ ...config, include_ocr: true })).rejects.toThrow("did not return the agent + OCR package");
    expect(stubs.anchor.click).not.toHaveBeenCalled();
  });
  it("reports expired or consumed tokens without saving an error as an executable", async () => {
    const stubs = downloadStubs();
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({ detail: "Enrollment token expired or used" }),
          {
            status: 409,
          },
        ),
      ),
    );
    await expect(downloadEndpointInstaller(config)).rejects.toThrow(
      "Enrollment token expired or used",
    );
    expect(stubs.createObjectURL).not.toHaveBeenCalled();
    expect(stubs.anchor.click).not.toHaveBeenCalled();
  });
  it("expires the management session if download authentication fails", async () => {
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "Session expired" }), {
          status: 401,
        }),
      ),
    );
    await expect(downloadEndpointInstaller(config)).rejects.toThrow(
      "Session expired",
    );
    expect(dispatchEvent.mock.calls[0][0].type).toBe("session-expired");
  });
  it("removes the private blob even when the browser cannot start a download", async () => {
    vi.useFakeTimers();
    const stubs = downloadStubs();
    stubs.anchor.click.mockImplementation(() => {
      throw new Error("Download unavailable");
    });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("MZ")));
    await expect(downloadEndpointInstaller(config)).rejects.toThrow(
      "Download unavailable",
    );
    expect(stubs.anchor.remove).toHaveBeenCalledOnce();
    vi.runAllTimers();
    expect(stubs.revokeObjectURL).toHaveBeenCalledOnce();
  });
});
describe("role boundaries in the console", () => {
  it("restricts configuration to administrators", () => {
    expect(canEdit("admin")).toBe(true);
    expect(canEdit("analyst")).toBe(false);
    expect(canEdit("viewer")).toBe(false);
  });
  it("never offers evidence actions to viewers", () => {
    expect(canInvestigate("viewer")).toBe(false);
    expect(canInvestigate("analyst")).toBe(true);
  });
});
describe("authenticated API transport and privacy", () => {
  it("sends management authorization explicitly and never ambient cookies", async () => {
    const fetcher = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ items: [] })));
    vi.stubGlobal("fetch", fetcher);
    setToken("session-example");
    await api("/incidents");
    expect(fetcher).toHaveBeenCalledWith(
      "/api/incidents",
      expect.objectContaining({
        credentials: "omit",
        headers: { Authorization: "Bearer session-example" },
      }),
    );
  });
  it("does not retain authorization after signout", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response("{}"));
    vi.stubGlobal("fetch", fetcher);
    setToken("previous-session");
    setToken("");
    await api("/health");
    expect(fetcher.mock.calls[0][1].headers).not.toHaveProperty(
      "Authorization",
    );
  });
  it("never exposes rejected password or exact-match inputs from validation errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            detail: [
              {
                loc: ["body", "password"],
                msg: "Use at least 14 characters",
                input: "private-value",
              },
            ],
          }),
          { status: 422 },
        ),
      ),
    );
    await expect(send("/users", { password: "private-value" })).rejects.toThrow(
      "password: Use at least 14 characters",
    );
    try {
      await api("/users");
    } catch (e) {
      expect(String(e)).not.toContain("private-value");
    }
  });
  it("expires the UI session on protected-route authentication failures", async () => {
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "Session expired" }), {
          status: 401,
        }),
      ),
    );
    await expect(api("/evidence/example")).rejects.toThrow("Session expired");
    expect(dispatchEvent.mock.calls[0][0].type).toBe("session-expired");
  });
  it("keeps a login failure within the login form", async () => {
    const dispatchEvent = vi.fn();
    vi.stubGlobal("window", { dispatchEvent });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "Invalid credentials" }), {
          status: 401,
        }),
      ),
    );
    await expect(send("/auth/login", {})).rejects.toThrow(
      "Invalid credentials",
    );
    expect(dispatchEvent).not.toHaveBeenCalled();
  });
  it("preserves absent exact values while normalizing policy input", () => {
    const p = blankPolicy();
    p.keywords = ["  confidential ", ""];
    p.conditions.destinations = ["storage.example", "  "];
    const normalized = policyPayload(p);
    expect(normalized.keywords).toEqual(["confidential"]);
    expect(normalized.conditions.destinations).toEqual(["storage.example"]);
    expect(normalized).not.toHaveProperty("exact_values");
    expect(policyPayload({ ...p, exact_values: [] })).toHaveProperty(
      "exact_values",
      [],
    );
    expect(p.keywords).toHaveLength(2);
  });
});
describe("policy setup", () => {
  it("cleans context phrases without splitting commas and preserves configured validators and thresholds", () => {
    const p = {
      ...blankPolicy(),
      custom_patterns: [
        {
          name: "Account",
          pattern: String.raw`\b[0-9]{9}\b`,
          context_keywords: [
            "  account number ",
            "",
            "  ",
            "Finance, internal",
          ],
          context_distance: 0,
          validator: "ssn",
          min_matches: 3,
        },
      ],
    };
    const result = policyPayload(p);
    expect(result.custom_patterns[0]).toEqual({
      ...p.custom_patterns[0],
      context_keywords: ["account number", "Finance, internal"],
      context_match: "any",
      context_direction: "both",
      context_excluded_keywords: [],
    });
    expect(p.custom_patterns[0].context_keywords).toHaveLength(4);
  });
  it("keeps old regex policies compatible without changing enforcement settings", () => {
    const p = {
      ...blankPolicy(),
      mode: "enforce",
      action: "warn",
      custom_patterns: [
        { name: "Employee", pattern: String.raw`\bEMP-[0-9]{6}\b` },
      ],
    };
    const result = policyPayload(p);
    expect(result.custom_patterns[0]).toEqual({
      ...p.custom_patterns[0],
      context_keywords: [],
      context_distance: 100,
      context_match: "any",
      context_direction: "both",
      context_excluded_keywords: [],
      validator: "none",
      min_matches: 1,
    });
    expect(result.mode).toBe("enforce");
    expect(result.action).toBe("warn");
  });
  it("starts in audit mode without raw exact-match values", () => {
    const p = blankPolicy();
    expect(p.mode).toBe("audit");
    expect(p).not.toHaveProperty("exact_values");
    expect(p.conditions.detectors).toEqual([]);
  });
  it("isolates policy draft conditions", () => {
    const a = blankPolicy();
    a.conditions.detectors.push("pii");
    expect(blankPolicy().conditions.detectors).toEqual([]);
  });
  it("normalizes editable exact-match lists", () => {
    expect(split("  alpha, beta\n\n gamma ")).toEqual([
      "alpha",
      "beta",
      "gamma",
    ]);
  });
  it("understands paginated API responses", () => {
    expect(list({ items: [{ id: "one" }], total: 1 })).toEqual([{ id: "one" }]);
    expect(list(null)).toEqual([]);
  });
});
