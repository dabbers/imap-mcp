import assert from "node:assert/strict";
import { connectorCidrs } from "../scripts/connector-cidrs.mjs";
assert.equal(connectorCidrs({prefixes: [{ipv4Prefix:"192.0.2.0/24"}, {ipv6Prefix:"2001:db8::/32"}, "192.0.2.0/24"]}), "160.79.104.0/21,192.0.2.0/24,2001:db8::/32");
assert.equal(connectorCidrs({prefixes: [{ipv4Prefix:"192.0.2.0/24"}]}, ""), "192.0.2.0/24");
for (const prefixes of [[], ["0.0.0.0/0"], ["::/0"], ["bad"], [{bogus:"192.0.2.0/24"}]]) assert.throws(() => connectorCidrs({prefixes}));
console.log("PASS official prefix parser, deduplication, empty/malformed/wildcard prefix rejection");
