// Generate deploy-time configuration from the official OpenAI connector ranges.
// Never broaden a live firewall automatically or fall back to an unverified range.
import { isIP } from "node:net";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

export function connectorCidrs(document, base = "160.79.104.0/21") {
  if (!Array.isArray(document?.prefixes) || !document.prefixes.length) {
    throw new Error("OpenAI connector prefixes are missing or empty");
  }
  const validate = (cidr) => {
    if (typeof cidr !== "string") throw new Error("Invalid connector CIDR");
    const match = /^([^/]+)\/(\d+)$/.exec(cidr);
    const version = match && isIP(match[1]);
    if (!match || !version || Number(match[2]) < 1 || Number(match[2]) > (version === 4 ? 32 : 128)) {
      throw new Error(`Invalid connector CIDR: ${cidr}`);
    }
    return cidr;
  };
  const openai = document.prefixes.map((p) => {
    // AWS-style published prefixes or equivalent string entries.
    if (typeof p === "string") return validate(p);
    if (p && typeof p === "object") {
      const fields = [p.ipv4Prefix, p.ipv6Prefix, p.ip_prefix, p.ipv6_prefix].filter((v) => v !== undefined);
      if (fields.length === 1) return validate(fields[0]);
    }
    throw new Error("Unexpected OpenAI connector prefix format");
  });
  return [...new Set([...base.split(",").map((s) => s.trim()).filter(Boolean).map(validate), ...openai])].join(",");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    // Optional previously retrieved official JSON, useful for an offline deploy.
    const file = process.argv[2];
    const data = file ? JSON.parse(await readFile(file, "utf8")) : await (async () => {
      const response = await fetch("https://openai.com/chatgpt-connectors.json", {
        signal: AbortSignal.timeout(15_000), redirect: "follow",
      });
      if (!response.ok || new URL(response.url).protocol !== "https:") throw new Error(`OpenAI prefix retrieval failed (${response.status})`);
      return response.json();
    })();
    // BASE_CONNECTOR_CIDRS is for separately maintained non-OpenAI networks only.
    console.log("ALLOWED_CIDRS=" + connectorCidrs(data, process.env.BASE_CONNECTOR_CIDRS));
  } catch (error) {
    console.error("Could not generate connector allowlist:", error.message);
    process.exitCode = 1;
  }
}
