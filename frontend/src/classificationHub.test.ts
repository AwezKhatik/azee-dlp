import { describe, expect, it } from "vitest";
import { classificationCapabilities, classificationTabs, resolveClassificationTab, classificationSection, classificationState } from "./classificationHub";

describe("central classification navigation", () => {
  it("keeps legacy destinations inside their existing classification tools", () => {
    expect(resolveClassificationTab("Protected Documents")).toBe("protected");
    expect(resolveClassificationTab("EDM Datasets")).toBe("protected");
    expect(resolveClassificationTab("Regex Dictionaries")).toBe("protected");
    expect(resolveClassificationTab("ML Evaluation")).toBe("settings");
    expect(resolveClassificationTab("Detection Testing")).toBe("testing");
    expect(resolveClassificationTab("Endpoints")).toBeNull();
  });
  it("offers configuration only for available implementations and keeps ML evaluation explicit", () => {
    const tabs = new Set(classificationTabs.map(tab => tab.id));
    for (const capability of classificationCapabilities) {
      if (capability.tab) expect(tabs.has(classificationSection(capability.tab))).toBe(true);
      if (capability.status === "Not implemented") expect(capability.tab).toBeUndefined();
    }
    expect(classificationCapabilities.find(item => item.id === "ml")?.status).toBe("Evaluation only");
    expect(classificationCapabilities.find(item => item.id === "edm")?.detail).toContain("not synchronized");
  });
  it('uses four sections and accurate enterprise coverage vocabulary',()=>{
    expect(classificationTabs.map(item=>item.label)).toEqual(['Classifications','Data Library','Test & Validate','Settings']);
    expect(classificationState('Partial')).toBe('Partially Supported');
    expect(classificationState('Evaluation only')).toBe('Experimental');
    expect(classificationState('Implemented')).toBe('Operational');
  });
});
