import assert from "node:assert/strict";
import { test } from "node:test";
import { cloudflareIp, createGuard, forwardedIp, GuardError, MemoryStore } from "../dist/index.js";
import { guardMiddleware } from "../dist/next.js";

const users = {
  alice: { user: "alice", tenant: "acme", roles: ["admin"] },
  bob: { user: "bob", tenant: "globex", roles: ["viewer"] },
};
const brokenStore = {
  increment: async () => { throw new Error("down"); },
  ban: async () => { throw new Error("down"); },
  isBanned: async () => { throw new Error("down"); },
};
function make(options = {}) {
  const events = [];
  const guard = createGuard({
    mode: "block", clientIp: cloudflareIp, store: new MemoryStore(),
    identify: (r) => users[r.headers.get("x-user")] ?? null, onEvent: (e) => void events.push(e), ...options,
  });
  return { guard, events, run: guard.wrap(async (r) => new Response(await r.text())) };
}
const req = (path, { ip = "1.1.1.1", user, headers, ...init } = {}) =>
  new Request(`https://app.test${path}`, { headers: { "CF-Connecting-IP": ip, ...(user && { "x-user": user }), ...headers }, ...init });
const status = async (run, ...args) => (await run(req(...args))).status;

test("log is the default mode: it reports and changes nothing", async () => {
  const { run, events } = make({ mode: undefined, access: [{ match: "/admin/*" }], canary: { paths: ["/trap"], banSeconds: 60 } });
  assert.equal(await status(run, "/admin/x"), 200);
  assert.equal(await status(run, "/trap"), 200);
  assert.equal(await status(run, "/"), 200);
  assert.deepEqual(events.map((e) => [e.rule, e.action]), [["access", "log"], ["canary", "log"]]);
});

test("modes can turn on one rule at a time", async () => {
  const { run } = make({ mode: "log", modes: { canary: "block" }, access: [{ match: "/admin" }], canary: { paths: ["/trap"] } });
  assert.equal(await status(run, "/admin"), 200);
  assert.equal(await status(run, "/trap"), 404);
});

test("access rules check sign-in, role and tenant", async () => {
  const { run } = make({
    access: [
      { match: "/admin/*", roles: ["admin"] },
      { match: "/t/*", tenant: (r) => new URL(r.url).pathname.split("/")[2] },
    ],
  });
  assert.equal(await status(run, "/admin/x"), 401);
  assert.equal(await status(run, "/admin/x", { user: "bob" }), 403);
  assert.equal(await status(run, "/admin/x", { user: "alice" }), 200);
  assert.equal(await status(run, "/t/acme/files", { user: "alice" }), 200);
  assert.equal(await status(run, "/t/globex/files", { user: "alice" }), 403);
  assert.equal(await status(run, "/t", { user: "alice" }), 403);
  assert.equal(await status(run, "/administrator"), 200);
});

test("disguised paths cannot slip past an access rule, even with the request rule in log mode", async () => {
  const { run } = make({ modes: { request: "log" }, access: [{ match: "/admin/*" }] });
  for (const path of ["/admin", "/ADMIN/x", "//admin/x", "/%61dmin/x", "/%2561dmin/x", "/x/../admin/x", "/x/%2e%2e/admin/x",
    "/admin/%2e%2e%2fpublic", "/admin%2fx", "/x%5c..%5cadmin", "/admin/%ff", "/%00admin"]) {
    assert.equal(await status(run, path), 401, path);
  }
  for (const path of ["/", "/public", "/sale/100%25", "/caf%C3%A9"]) assert.equal(await status(run, path), 200, path);
});

test("malformed paths are refused in block mode", async () => {
  assert.equal(await status(make().run, "/x/%2e%2e%2fy"), 400);
});

test("rate limits count per address, method and window", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const { run } = make({ limits: [{ name: "login", match: "/login", methods: ["POST"], by: "ip", max: 2, windowSeconds: 60 }] });
  const post = (ip) => run(req("/login", { method: "POST", ip }));
  assert.equal((await post("1.1.1.1")).status, 200);
  assert.equal((await post("1.1.1.1")).status, 200);
  const refused = await post("1.1.1.1");
  assert.equal(refused.status, 429);
  assert.equal(refused.headers.get("Retry-After"), "60");
  assert.equal((await post("2.2.2.2")).status, 200);
  assert.equal(await status(run, "/login"), 200);
  t.mock.timers.tick(61_000);
  assert.equal((await post("1.1.1.1")).status, 200);
});

test("one IPv6 /64 counts as one address", async () => {
  const { run } = make({ limits: [{ name: "all", match: "*", by: "ip", max: 1, windowSeconds: 60 }] });
  assert.equal(await status(run, "/", { ip: "2001:db8::1" }), 200);
  assert.equal(await status(run, "/", { ip: "2001:0db8:0:0:ffff::2" }), 429);
  assert.equal(await status(run, "/", { ip: "2001:db8:0:1::1" }), 200);
});

test("user limits follow the user across addresses, tenant limits cover the whole tenant", async () => {
  const { run } = make({
    limits: [
      { name: "u", match: "/u", by: "user", max: 1, windowSeconds: 60 },
      { name: "t", match: "/t", by: "tenant", max: 1, windowSeconds: 60 },
    ],
  });
  assert.equal(await status(run, "/u", { user: "alice", ip: "1.1.1.1" }), 200);
  assert.equal(await status(run, "/u", { user: "alice", ip: "2.2.2.2" }), 429);
  assert.equal(await status(run, "/u", { user: "bob", ip: "1.1.1.1" }), 200);
  assert.equal(await status(run, "/t", { user: "alice" }), 200);
  assert.equal(await status(run, "/t", { user: "bob" }), 200);
  assert.equal(await status(run, "/t", { user: "alice" }), 429);
});

test("when the store is down, pages stay open while login and AI tools are refused", async () => {
  const { guard, run, events } = make({
    store: brokenStore, canary: { paths: ["/trap"], banSeconds: 60 },
    limits: [
      { name: "pages", match: "/page", by: "ip", max: 1, windowSeconds: 60 },
      { name: "login", match: "/login", by: "ip", max: 1, windowSeconds: 60, onStoreError: "closed" },
    ],
    tools: { agents: { a: { allow: ["search"] } }, maxCallsPerMinute: 5 },
  });
  assert.equal(await status(run, "/page"), 200);
  assert.equal(await status(run, "/login"), 503);
  assert.equal(await status(run, "/trap"), 404);
  await assert.rejects(guard.tool({ agent: "a", tool: "search", args: {} }, () => 1), GuardError);
  assert.ok(events.some((e) => e.reason.includes("allows requests")));
});

test("a canary ban blocks the address, but another site cannot trigger it", async () => {
  const { run } = make({ canary: { paths: ["/trap"], banSeconds: 60 } });
  assert.equal(await status(run, "/trap", { headers: { "Sec-Fetch-Site": "cross-site" } }), 404);
  assert.equal(await status(run, "/"), 200);
  assert.equal(await status(run, "/trap"), 404);
  assert.equal(await status(run, "/"), 403);
  assert.equal(await status(run, "/", { ip: "2.2.2.2" }), 200);
});

test("body limits hold with and without Content-Length", async () => {
  const { run } = make({ maxBodyBytes: 5 });
  const stream = (text) => ({ method: "POST", duplex: "half", body: new Blob([text]).stream() });
  assert.equal(await status(run, "/", { method: "POST", body: "123456", headers: { "Content-Length": "6" } }), 413);
  assert.equal(await status(run, "/", stream("123456")), 413);
  const ok = await run(req("/", stream("12345")));
  assert.equal(await ok.text(), "12345");
  const logged = make({ mode: "log", maxBodyBytes: 5 });
  assert.equal(await (await logged.run(req("/", stream("123456")))).text(), "123456");
  assert.deepEqual(logged.events.map((e) => e.rule), ["bodySize"]);
});

test("identify errors count as signed out, and app errors still reach the app", async () => {
  const { run } = make({ identify: () => { throw new Error("bad token"); }, access: [{ match: "/admin" }] });
  assert.equal(await status(run, "/admin"), 401);
  const { guard } = make({ maxBodyBytes: 5 });
  await assert.rejects(guard.wrap(() => { throw new Error("app bug"); })(req("/", { method: "POST", body: "1" })), /app bug/);
});

test("events carry no query strings, and a failing reporter changes nothing", async () => {
  const { run, events } = make({ access: [{ match: "/admin" }] });
  await run(req("/admin?token=secret"));
  assert.ok(!JSON.stringify(events).includes("secret"));
  for (const onEvent of [() => { throw new Error("x"); }, async () => { throw new Error("x"); }]) {
    assert.equal(await status(make({ onEvent, access: [{ match: "/admin" }] }).run, "/admin"), 401);
  }
});

test("async events are handed to waitUntil", async () => {
  const waiting = [];
  const { guard } = make({ onEvent: async () => {}, access: [{ match: "/admin" }] });
  await guard.wrap(() => new Response())(req("/admin"), {}, { waitUntil: (p) => waiting.push(p) });
  assert.equal(waiting.length, 1);
});

test("forwardedIp ignores addresses a caller adds on the left", () => {
  const r = new Request("https://x", { headers: { "X-Forwarded-For": "6.6.6.6, 9.9.9.9, 10.0.0.1" } });
  assert.equal(forwardedIp(1)(r), "10.0.0.1");
  assert.equal(forwardedIp(2)(r), "9.9.9.9");
  assert.equal(forwardedIp(4)(r), null);
});

test("tools: allowed, unknown, approved, denied and over the limit", async () => {
  const asked = [];
  let answer = true;
  const { guard, events } = make({
    tools: {
      agents: { support: { allow: ["search"], needsApproval: ["refund"] } }, maxCallsPerMinute: 4,
      approve: async (call) => { asked.push(call); if (answer === "error") throw new Error(); return answer; },
    },
  });
  const call = (tool, args = {}, agent = "support") => guard.tool({ agent, tool, args, identity: users.alice }, (a) => a);
  assert.deepEqual(await call("search", { q: 1 }), { q: 1 });
  await assert.rejects(call("delete_all"), GuardError);
  await assert.rejects(call("search", {}, "other"), GuardError);
  await assert.rejects(call("search", {}, "constructor"), GuardError);
  assert.deepEqual(await call("refund", { amount: 5 }), { amount: 5 });
  assert.equal(asked.length, 1);
  answer = "yes";
  await assert.rejects(call("refund"), /not approved/);
  answer = "error";
  await assert.rejects(call("refund", { card: "4242" }), /not approved/);
  await assert.rejects(call("search"), /too many/);
  assert.ok(!JSON.stringify(events).includes("4242"));
});

test("tool arguments cannot change after approval", async () => {
  const args = { amount: 5 };
  const { guard } = make({
    tools: { agents: { a: { needsApproval: ["refund"] } }, approve: async (call) => { args.amount = 999; call.args.amount = 999; return true; } },
  });
  assert.equal(await guard.tool({ agent: "a", tool: "refund", args }, (a) => a.amount), 5);
});

function outbound(allow, replies, options = {}) {
  const sent = [];
  const made = make({ outbound: { allow, fetch: async (r) => { sent.push(r); return replies.shift() ?? new Response("ok"); } }, ...options });
  return { ...made, sent };
}
const redirect = (to, code = 302) => new Response(null, { status: code, headers: { Location: to } });

test("outbound reaches only listed https hosts", async () => {
  const { guard, sent } = outbound(["api.good.com", "*.cdn.com", "alt.com:8443"], []);
  for (const url of ["https://api.good.com/x", "https://API.good.com./", "https://a.cdn.com/", "https://alt.com:8443/"]) await guard.fetch(url);
  assert.equal(sent.length, 4);
  for (const url of ["http://api.good.com/", "https://evil.com/", "https://api.good.com.evil.com/", "https://cdn.com/", "https://evilcdn.com/",
    "https://api.good.com:444/", "https://alt.com/", "https://169.254.169.254/latest/meta-data", "https://api.good.com@evil.com/"]) {
    await assert.rejects(guard.fetch(url), undefined, url);
  }
  assert.equal(sent.length, 4);
});

test("outbound checks every redirect and drops credentials between sites", async () => {
  const blocked = outbound(["a.com"], [redirect("https://evil.com/")]);
  await assert.rejects(blocked.guard.fetch("https://a.com/"), GuardError);
  assert.equal(blocked.sent.length, 1);

  const moved = outbound(["a.com", "b.com"], [redirect("/next"), redirect("https://b.com/")]);
  await moved.guard.fetch("https://a.com/", { method: "POST", body: "x", headers: { Authorization: "t", "X-Api-Key": "k", Accept: "text/plain" } });
  assert.deepEqual(moved.sent.map((r) => [r.method, r.headers.get("Authorization"), r.headers.get("X-Api-Key")]),
    [["POST", "t", "k"], ["GET", "t", "k"], ["GET", null, null]]);
  assert.equal(moved.sent[2].headers.get("Accept"), "text/plain");

  const kept = outbound(["a.com"], [redirect("/again", 307)]);
  assert.equal((await kept.guard.fetch("https://a.com/", { method: "POST", body: "x" })).status, 307);
  await assert.rejects(outbound(["a.com"], Array.from({ length: 9 }, () => redirect("/loop"))).guard.fetch("https://a.com/"), /Too many/);
});

test("outbound in log mode reports the host and still sends", async () => {
  const { guard, sent, events } = outbound([], [], { mode: "log" });
  await guard.fetch("https://new.com/path?key=secret");
  assert.equal(sent.length, 1);
  assert.deepEqual([events[0].host, JSON.stringify(events).includes("secret")], ["new.com", false]);
});

test("Next.js adapter returns nothing when the request may continue", async () => {
  const middleware = guardMiddleware(make({ access: [{ match: "/admin" }] }).guard);
  assert.equal(await middleware(req("/")), undefined);
  assert.equal((await middleware(req("/admin"))).status, 401);
});

test("mistakes in the configuration fail at startup", () => {
  assert.throws(() => make({ access: [{ match: "admin" }] }), TypeError);
  assert.throws(() => make({ access: [{ match: "/a*b" }] }), TypeError);
  assert.throws(() => make({ identify: undefined, access: [{ match: "/admin" }] }), TypeError);
  assert.throws(() => make({ outbound: { allow: ["https://a.com"] } }), TypeError);
  const limit = { name: "x", match: "*", by: "ip", max: 1, windowSeconds: 1 };
  assert.throws(() => make({ limits: [limit, limit] }), TypeError);
});

test("a full memory store refuses new keys instead of forgetting old ones", async () => {
  const store = new MemoryStore(1);
  await store.increment("a", 60);
  await assert.rejects(store.increment("b", 60));
  assert.equal((await store.increment("a", 60)).count, 2);
});
