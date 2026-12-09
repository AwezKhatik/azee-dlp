import { describe, expect, it } from "vitest";
import { deviceControlLabel, deviceInventoryLabel, devicePolicyResultLabel, endpointHealthLabel, endpointHealthTone } from "./devices";

describe("endpoint device reporting", () => {
  it("does not imply that configured restrictions are verified enforcement", () => {
    expect(deviceControlLabel("configured_deny_write")).toBe("Deny-write configured");
    expect(deviceControlLabel("conflict")).toBe("Policy conflict");
    expect(deviceControlLabel(undefined)).toBe("Not reported");
    expect(deviceControlLabel("allowed")).toBe("Not reported");
  });
  it("distinguishes missing or incomplete inventory from a successful report", () => {
    expect(deviceInventoryLabel(undefined)).toBe("Not reported");
    expect(deviceInventoryLabel("partial")).toBe("Partial inventory");
    expect(deviceInventoryLabel("failed")).toBe("Inventory failed");
    expect(deviceInventoryLabel("ready")).toBe("Inventory reported");
  });
  it("keeps acknowledgement, administrator failures and runtime verification distinct", () => {
    expect(devicePolicyResultLabel("configured_pending_verification")).toBe("Configured · verification required");
    expect(devicePolicyResultLabel("restored_pending_verification")).toBe("Restored · verification required");
    expect(devicePolicyResultLabel("administrator_required")).toBe("Administrator required");
    expect(devicePolicyResultLabel("blocked")).toBe("Not reported");
  });
  it("does not present missing or merely configured health as tested protection", () => {
    expect(endpointHealthLabel("configured")).toBe("Configured · not verified");
    expect(endpointHealthLabel("stale")).toBe("Stale report");
    expect(endpointHealthLabel(undefined)).toBe("Not reported");
    expect(endpointHealthLabel("unrecognized")).toBe("Not reported");
  });
  it("draws attention to an outdated reported policy version", () => {
    expect(endpointHealthLabel("outdated")).toBe("Outdated");
    expect(endpointHealthTone("outdated")).toBe("medium");
    expect(endpointHealthTone("current")).toBe("neutral");
  });
});
