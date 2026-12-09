import { describe, expect, it } from "vitest";
import { edmMetadata, edmRules, edmUpload } from "./edm";
import { blankPolicy, policyPayload } from "./api";

describe("structured EDM administration", () => {
  it("restricts metadata updates and preserves optimistic version", () => {
    expect(edmMetadata({ version: 3, name: " Customers ", classification: " Financial ", owner: " HR ", enabled: false, hashes: ["never send"] })).toEqual({ version: 3, name: "Customers", classification: "Financial", owner: "HR", enabled: false });
  });
  it("maps selected columns only and strips incidental preview data", () => {
    const file = new File(["name,account\nSynthetic,123456789"], "records.csv");
    const body = edmUpload({ name: " Customers ", classification: "Financial", schema: [{ name: "account", normalizer: "digits", sample: "must not send" }] }, file);
    expect(body.get("file")).toBe(file);
    expect(body.get("schema")).toBe('[{"name":"account","normalizer":"digits"}]');
    expect(body.get("name")).toBe("Customers");
  });
  it("replaces CSV with its version without resetting schema or metadata", () => {
    const body = edmUpload({ version: 6, name: "Customers", schema: [] }, new File(["synthetic"], "replacement.csv"), true);
    expect(body.get("version")).toBe("6");
    expect(body.has("schema")).toBe(false);
    expect(body.has("name")).toBe(false);
  });
  it("preserves unavailable links and intentional zero-support and zero-distance rules", () => {
    const rule = { dataset_id: "unavailable", primary_field: "account", supporting_fields: [], min_supporting_fields: 0, proximity: 0, raw_value: "never send" };
    expect(blankPolicy().edm_rules).toEqual([]);
    expect(policyPayload({ edm_rules: [rule] }).edm_rules).toEqual([{ dataset_id: "unavailable", primary_field: "account", supporting_fields: [], min_supporting_fields: 0, proximity: 0 }]);
    expect(edmRules([{ dataset_id: "dataset", primary_field: "account", supporting_fields: ["name"] }])[0]).toMatchObject({ min_supporting_fields: 1, proximity: 100 });
  });
  it("sends explicit replacement normalization and uniqueness settings", () => {
    const file = new File(["account\n00123"], "replacement.csv");
    const body = edmUpload({ version: 6, schema: [{ name: "account", normalizer: "width_digits", unique: true, sample: "private" }] }, file, true);
    expect(JSON.parse(String(body.get("schema")))).toEqual([{ name: "account", normalizer: "width_digits", unique: true }]);
    expect(body.get("version")).toBe("6");
  });
});
