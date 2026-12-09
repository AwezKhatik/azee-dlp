export function remoteInstallerIssue(value: string): string {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (host === "localhost" || host.endsWith(".localhost") || /^127\./.test(host) || host === "::1" || host === "0.0.0.0" || host === "::" || /^::ffff:7f[0-9a-f]{2}:/.test(host))
      return "This address works only on the same computer. Enter the server's reachable HTTPS address for another computer.";
    if (url.protocol !== "https:") return "Another computer requires HTTPS with a trusted server certificate.";
    if (url.username || url.password || url.search || url.hash || !["", "/", "/api", "/api/"].includes(url.pathname)) return "Use only the server HTTPS origin, without credentials or extra paths.";
    return "";
  } catch { return "Enter the server's reachable HTTPS address."; }
}
