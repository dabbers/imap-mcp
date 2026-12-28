import { BlockList, isIP } from "node:net";

/** Shared IPv4/IPv6 CIDR semantics, including IPv4-mapped IPv6 sockets. */
export function createIpAllowlist(cidrs: string[]): (ip: string) => boolean {
  const list = new BlockList();
  for (const cidr of cidrs) {
    const match = /^([^/]+)(?:\/(\d+))?$/.exec(cidr);
    const version = match && isIP(match[1]);
    if (!match || !version) throw new Error(`Bad CIDR in ALLOWED_CIDRS: ${cidr}`);
    const max = version === 4 ? 32 : 128;
    const prefix = match[2] === undefined ? max : Number(match[2]);
    if (prefix < 0 || prefix > max) throw new Error(`Bad CIDR in ALLOWED_CIDRS: ${cidr}`);
    list.addSubnet(match[1], prefix, version === 4 ? "ipv4" : "ipv6");
  }
  return (ip) => {
    if (!cidrs.length) return true; // explicit local/test opt-out; Compose keeps a default
    const version = isIP(ip);
    return !!version && list.check(ip, version === 4 ? "ipv4" : "ipv6");
  };
}
