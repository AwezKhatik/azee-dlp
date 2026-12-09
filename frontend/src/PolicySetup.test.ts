import { afterEach, describe, expect, it, vi } from "vitest";
import { guidedPolicyDraft, suggestedChannels, syntheticPolicyExample, testGuidedPolicy } from "./PolicySetup";

const template = {
  id: "do-not-update-existing", version: 3, name: "Payment data", enabled: true, mode: "enforce", action: "block",
  conditions: { detectors: ["payment_card"], channels: ["managed_transfer"], excluded_users: ["service-user"], min_size_bytes: 0 },
  custom_patterns: [{ name: "Existing rule", pattern: "existing-pattern", validator: "none", context_distance: 0 }],
};

afterEach(() => vi.unstubAllGlobals());

describe("guided policy setup", () => {
  it("opens a new disabled audit draft while preserving the intended action and existing detection rules", () => {
    const before = structuredClone(template);
    const draft = guidedPolicyDraft(template, ["discovery", "file_watch"]);
    expect(draft.enabled).toBe(false);
    expect(draft.mode).toBe("audit");
    expect(draft.action).toBe("block");
    expect(draft.id).toBeUndefined();
    expect(draft.version).toBeUndefined();
    expect(draft.conditions.detectors).toEqual(["payment_card"]);
    expect(draft.conditions.excluded_users).toEqual(["service-user"]);
    expect(draft.custom_patterns).toEqual(template.custom_patterns);
    draft.custom_patterns[0].name = "Changed draft";
    expect(template).toEqual(before);
  });
  it("requires explicit supported channels instead of creating an unrestricted rule", () => {
    expect(() => guidedPolicyDraft(template, [])).toThrow("at least one");
    expect(() => guidedPolicyDraft(template, ["arbitrary_browser_upload"])).toThrow("supported");
    expect(guidedPolicyDraft(template, ["discovery", "discovery"]).conditions.channels).toEqual(["discovery"]);
  });
  it("starts unrestricted templates with observation channels and preserves supported template channels", () => {
    expect(suggestedChannels(template)).toEqual(["managed_transfer"]);
    expect(suggestedChannels({ conditions: {} })).toEqual(["discovery", "file_watch"]);
    expect(suggestedChannels({ conditions: { channels: ["email", "upload_gateway"] } })).toEqual(["upload_gateway"]);
  });
  it("uses synthetic examples rather than creating new regex definitions", () => {
    expect(syntheticPolicyExample(template)).toContain("4111 1111 1111 1111");
    expect(syntheticPolicyExample({ conditions: { detectors: ["secret"] } })).toContain("synthetic_example");
    expect(syntheticPolicyExample({ custom_patterns: [{ pattern: "unknown" }] })).toBe("");
  });
  it("uses the existing simulation API and never saves or enables the editable draft", async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ matched: true, action: "audit", risk_score: 20, findings: [] }), { status: 200 }));
    vi.stubGlobal("fetch", fetcher);
    const draft = guidedPolicyDraft(template, ["managed_transfer"]);
    const result = await testGuidedPolicy(draft, "Synthetic payment test: 4111 1111 1111 1111", "managed_transfer");
    expect(result.matched).toBe(true);
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher.mock.calls[0][0]).toBe("/api/policies/test");
    const body = JSON.parse(fetcher.mock.calls[0][1].body);
    expect(body.policy.enabled).toBe(true);
    expect(body.policy.mode).toBe("audit");
    expect(body.policy.action).toBe("block");
    expect(body.channel).toBe("managed_transfer");
    expect(draft.enabled).toBe(false);
    expect(draft.mode).toBe("audit");
  });
  it("rejects unsupported or unselected test channels before sending content", async () => {
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    const draft = guidedPolicyDraft(template, ["discovery"]);
    await expect(testGuidedPolicy(draft, "Synthetic", "managed_transfer")).rejects.toThrow("included");
    await expect(testGuidedPolicy(draft, "", "discovery")).rejects.toThrow("synthetic test sample");
    expect(fetcher).not.toHaveBeenCalled();
  });
});
