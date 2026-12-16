import { Budget, BudgetExceeded } from "../dist/budget.js";
let fails = 0; const check = (n, ok, x = "") => { console.log(`${ok ? "PASS" : "FAIL"}  ${n} ${x}`); if (!ok) fails++; };
let tripped = 0;
const b = new Budget({ callsPerMin: 5, searchesPerHour: 3, bodiesPerHour: 4, bodiesPerDay: 6, distinctBodiesPerDay: 3, tripwireRejects: 3 }, () => tripped++);
const tryc = (f) => { try { f(); return null; } catch (e) { return e; } };

for (let i = 0; i < 5; i++) b.call();
check("6th call/min rejected", tryc(() => b.call()) instanceof BudgetExceeded);
const b2 = new Budget({ callsPerMin: 100, searchesPerHour: 3, bodiesPerHour: 4, bodiesPerDay: 6, distinctBodiesPerDay: 3, tripwireRejects: 3 }, () => tripped++);
b2.body("INBOX:1"); b2.body("INBOX:2"); b2.body("INBOX:1"); // re-read doesn't count as distinct
check("re-read same uid not distinct", b2.snapshot().distinctToday === 2);
b2.body("INBOX:3");
check("4th distinct/day rejected", tryc(() => b2.body("INBOX:4")) instanceof BudgetExceeded);
check("re-read of seen uid still blocked by hourly cap (4 used)", tryc(() => b2.body("INBOX:1")) instanceof BudgetExceeded);
check("tripwire not yet", tripped === 0);
// Of the 2 rejects above, one was the distinct/day ceiling and one the hourly pacing cap.
tryc(() => b2.body("INBOX:9")); // hourly cap again: pacing, doesn't count
check("hourly-cap rejects don't trip", tripped === 0 && !b2.tripped);
const e = tryc(() => b2.body("INBOX:9"));
check("error text tells the model not to loop", /do not retry in a loop/.test(e?.message ?? ""));

// Pacing rejects (calls/min, searches/hour, bodies/hour) never trip; ceiling rejects do.
let t3 = 0;
const b3 = new Budget({ callsPerMin: 2, searchesPerHour: 2, bodiesPerHour: 2, bodiesPerDay: 100, distinctBodiesPerDay: 100, tripwireRejects: 3 }, () => t3++);
b3.call(); b3.call();
for (let i = 0; i < 20; i++) tryc(() => b3.call());
b3.search(); b3.search();
for (let i = 0; i < 20; i++) tryc(() => b3.search());
b3.body("INBOX:1"); b3.body("INBOX:2");
for (let i = 0; i < 20; i++) tryc(() => b3.body("INBOX:1"));
check("60 pacing rejects (a parallel fan-out) do not trip", t3 === 0 && !b3.tripped);
check("pacing reject still refuses the call", tryc(() => b3.call()) instanceof BudgetExceeded);
check("pacing rejects not counted toward tripwire", b3.snapshot().ceilingRejectsThisHour === 0);

let t4 = 0;
const b4 = new Budget({ callsPerMin: 100, searchesPerHour: 100, bodiesPerHour: 100, bodiesPerDay: 2, distinctBodiesPerDay: 100, tripwireRejects: 3 }, () => t4++);
b4.body("INBOX:1"); b4.body("INBOX:2");
tryc(() => b4.body("INBOX:3")); tryc(() => b4.body("INBOX:3"));
check("2 daily-cap rejects: not yet", t4 === 0);
tryc(() => b4.body("INBOX:3"));
check("3rd daily-cap reject trips", t4 === 1 && b4.tripped);
check("after trip every call is refused", String(tryc(() => b4.call())?.message).includes("tripwire"));
b4.untrip();
check("fresh TOTP clears trip", tryc(() => b4.call()) === null);
check("daily cap survives re-auth", tryc(() => b4.body("INBOX:3")) instanceof BudgetExceeded);
process.exit(fails ? 1 : 0);
