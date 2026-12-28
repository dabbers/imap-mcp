import assert from "node:assert/strict";
import { createIpAllowlist } from "../dist/network.js";

const allow = createIpAllowlist(["160.79.104.0/21", "192.0.2.0/24", "2001:db8::/32"]);
for (const ip of ["160.79.104.1", "160.79.111.255", "192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"]) assert.ok(allow(ip), ip);
for (const ip of ["160.79.112.1", "192.0.3.1", "::ffff:192.0.3.1", "2001:db9::1", "not-an-ip", ""]) assert.ok(!allow(ip), ip);
for (const cidr of ["192.0.2.0/33", "2001:db8::/129", "192.0.2.0/nope", "192.0.2.0/1/2", "192.0.2.0/"]) assert.throws(() => createIpAllowlist([cidr]), /Bad CIDR/);
assert.ok(createIpAllowlist([])("127.0.0.1"));
console.log("PASS IPv4/IPv6 allowlist, mapped sockets, denied addresses, invalid CIDRs");
