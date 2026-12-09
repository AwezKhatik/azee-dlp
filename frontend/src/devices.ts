const inventoryLabels: Record<string, string> = {
  not_reported: "Not reported", ready: "Inventory reported", partial: "Partial inventory",
  failed: "Inventory failed", unsupported: "Unsupported", disabled: "Inventory disabled",
};
const controlLabels: Record<string, string> = {
  unconfigured: "Not configured", configured_deny_write: "Deny-write configured",
  conflict: "Policy conflict", failed: "Configuration failed", unsupported: "Unsupported",
};
export const deviceInventoryLabel = (status: unknown) => inventoryLabels[String(status)] || "Not reported";
export const deviceControlLabel = (status: unknown) => controlLabels[String(status)] || "Not reported";
const policyResultLabels: Record<string, string> = {
  unchanged: "No change requested", configured_pending_verification: "Configured · verification required",
  restored_pending_verification: "Restored · verification required", administrator_required: "Administrator required",
  conflict: "Policy conflict", failed: "Configuration failed", unsupported: "Unsupported",
};
export const devicePolicyResultLabel = (status: unknown) => policyResultLabels[String(status)] || "Not reported";
const healthLabels: Record<string, string> = {
  healthy: "Reported healthy", online: "Online", offline: "Offline", configured: "Configured · not verified",
  pending: "Pending", warning: "Needs attention", failed: "Failed", stale: "Stale report",
  unknown: "Not reported", not_reported: "Not reported", unsupported: "Unsupported", revoked: "Revoked",
  ready: "Reported ready", degraded: "Needs attention", unverified: "Not verified",
  needs_attention: "Needs attention", reported: "Checks reported", partial: "Partial coverage", disabled: "Disabled",
  current: "Current", outdated: "Outdated", scanned_clean: "Scanned · no findings", scanned_findings: "Scanned · findings",
  configured_pending_verification: "Configured · verification required", conflict: "Policy conflict",
};
export const endpointHealthLabel = (status: unknown) => healthLabels[String(status)] || "Not reported";
export function endpointHealthTone(status: unknown) {
  if (["failed", "offline", "revoked"].includes(String(status))) return "high";
  if (["warning", "stale", "degraded", "pending", "outdated"].includes(String(status))) return "medium";
  return "neutral";
}
