import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { after, before, beforeEach, test } from "node:test";
import Ajv from "ajv/dist/2020.js";
import { build } from "esbuild";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const WORKFLOW = "me/repo/.github/workflows/scan.yml@refs/heads/main";
const ISSUER = "https://issuer.test";
const SCOPE = { format: "atrwall/0", tool: "prowler", provider: "aws", account: "123" };
const SHOP = "s".repeat(32);
const BLOG = "b".repeat(32);
const FP = (n) => String(n).padStart(32, "0");
let mf, keys, jwksServer;

before(async () => {
  keys = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(keys.publicKey)), kid: "k", alg: "RS256" };
  jwksServer = createServer((_, res) => res.setHeader("content-type", "application/json").end(JSON.stringify({ keys: [jwk] })));
  await new Promise((r) => jwksServer.listen(0, "127.0.0.1", r));
  const bundle = await build({ entryPoints: ["src/index.ts"], bundle: true, format: "esm", write: false, conditions: ["workerd"] });
  mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text, compatibilityDate: "2026-12-01", d1Databases: ["DB"],
    bindings: {
      ALLOWED_WORKFLOWS: WORKFLOW, READ_TOKEN: "reader", EVENT_RETENTION_DAYS: "30", EVENT_TOKENS: JSON.stringify({ shop: SHOP, blog: BLOG }), OIDC_ISSUER: ISSUER,
      OIDC_JWKS_URL: `http://127.0.0.1:${jwksServer.address().port}/`,
    },
  }));
  const db = await mf.getD1Database("DB");
  const sql = readdirSync("migrations").sort().map((f) => readFileSync(`migrations/${f}`, "utf8")).join("\n").replace(/--.*$/gm, "");
  for (const statement of sql.split(";")) if (statement.trim()) await db.prepare(statement).run();
});
after(async () => { await mf?.dispose(); jwksServer?.close(); });
beforeEach(async () => {
  const db = await mf.getD1Database("DB");
  await db.batch([db.prepare("DELETE FROM findings"), db.prepare("DELETE FROM scans"), db.prepare("DELETE FROM guard_events")]);
});

const token = (run = 1, { claims = {}, audience = "atrwall", issuer = ISSUER, key = keys.privateKey, exp = "5m" } = {}) =>
  new SignJWT({ repository: "me/repo", workflow_ref: WORKFLOW, run_id: String(run), run_attempt: "1", ...claims })
    .setProtectedHeader({ alg: "RS256", kid: "k" }).setIssuedAt().setIssuer(issuer).setAudience(audience).setExpirationTime(exp).sign(key);
const finding = (n, extra = {}) => ({
  fingerprint: FP(n), check_id: "c", title: "t", severity: "high", service: "ec2", region: "r", resource_uid: `res-${n}`,
  resource_type: "x", detail: "d", remediation: "fix", categories: ["internet-exposed"], muted: false, ...extra,
});
const post = async (path, body, jwt) => mf.dispatchFetch(`http://w${path}`, {
  method: "POST", headers: { Authorization: `Bearer ${jwt}` }, body: JSON.stringify(body),
});
const get = async (path, t = "reader") => mf.dispatchFetch(`http://w${path}`, { headers: { Authorization: `Bearer ${t}` } });
const list = async (status) => (await (await get(`/v1/findings?status=${status}`)).json()).findings;
async function scan(run, findings, passed = []) {
  const jwt = await token(run);
  const batch = await post("/v1/scans/batch", { ...SCOPE, findings, passed }, jwt);
  assert.equal(batch.status, 200, await batch.text());
  return post("/v1/scans/complete", { ...SCOPE, expected: findings.length }, jwt);
}

test("rejects tokens that are not from the allowed workflow", async () => {
  const other = await generateKeyPair("RS256");
  const cases = [
    [401, await token(1, { key: other.privateKey })],
    [401, await token(1, { audience: "someone-else" })],
    [401, await token(1, { issuer: "https://evil.test" })],
    [401, await token(1, { exp: Math.floor(Date.now() / 1000) - 60 })],
    [403, await token(1, { claims: { workflow_ref: WORKFLOW.replace("main", "feature") } })],
    [403, await token(1, { claims: { workflow_ref: undefined } })],
  ];
  for (const [status, jwt] of cases) {
    assert.equal((await post("/v1/scans/batch", { ...SCOPE, findings: [finding(1)], passed: [] }, jwt)).status, status);
  }
  assert.equal((await list("open")).length, 0);
});

test("reading needs the read token", async () => {
  assert.equal((await get("/v1/findings", "wrong")).status, 401);
  assert.equal((await mf.dispatchFetch("http://w/v1/summary")).status, 401);
});

test("a pass proves a fix, silence only makes a finding stale", async () => {
  assert.equal((await scan(1, [finding(1), finding(2), finding(3)])).status, 200);
  const result = await (await scan(2, [finding(3)], [FP(1)])).json();
  assert.equal(result.stale, 1);
  assert.deepEqual((await list("fixed")).map((f) => f.fingerprint), [FP(1)]);
  assert.deepEqual((await list("stale")).map((f) => f.fingerprint), [FP(2)]);
  assert.deepEqual((await list("open")).map((f) => f.fingerprint), [FP(3)]);
});

test("a returning finding reopens and keeps its first-seen date", async () => {
  await scan(1, [finding(1)]);
  const [original] = await list("open");
  await scan(2, [], [FP(1)]);
  await scan(3, [finding(1)]);
  const [reopened] = await list("open");
  assert.equal(reopened.first_seen_at, original.first_seen_at);
  assert.equal(reopened.fixed_at, null);
});

test("an incomplete scan changes nothing to stale", async () => {
  await scan(1, [finding(1)]);
  const jwt = await token(2);
  await post("/v1/scans/batch", { ...SCOPE, findings: [finding(2)], passed: [] }, jwt);
  assert.equal((await post("/v1/scans/complete", { ...SCOPE, expected: 5 }, jwt)).status, 409);
  assert.equal((await list("stale")).length, 0);
});

test("another account is untouched, retries are safe, muted stays separate", async () => {
  await scan(1, [finding(1)]);
  const jwt = await token(2);
  const other = { ...SCOPE, account: "999" };
  const body = { ...other, findings: [finding(7, { muted: true })], passed: [] };
  await post("/v1/scans/batch", body, jwt);
  await post("/v1/scans/batch", body, jwt);
  assert.equal((await post("/v1/scans/complete", { ...other, expected: 1 }, jwt)).status, 200);
  assert.equal((await list("open")).length, 1);
  assert.equal((await list("muted")).length, 1);
});

test("rejects malformed findings and pages results by severity", async () => {
  const jwt = await token(1);
  const bad = { ...SCOPE, findings: [finding(1, { severity: "urgent" })], passed: [] };
  assert.equal((await post("/v1/scans/batch", bad, jwt)).status, 400);
  await scan(1, [finding(1, { severity: "low" }), finding(2, { severity: "critical" })]);
  const page = await (await get("/v1/findings?limit=1")).json();
  assert.equal(page.findings[0].severity, "critical");
  assert.equal(page.next_offset, 1);
  assert.deepEqual(page.findings[0].categories, ["internet-exposed"]);
});

test("two tools on the same account do not touch each other's findings", async () => {
  await scan(1, [finding(1)]);
  const jwt = await token(2);
  const gitleaks = { ...SCOPE, tool: "gitleaks" };
  await post("/v1/scans/batch", { ...gitleaks, findings: [finding(1, { title: "leak" })], passed: [] }, jwt);
  assert.equal((await (await post("/v1/scans/complete", { ...gitleaks, expected: 1 }, jwt)).json()).stale, 0);
  assert.equal((await list("open")).length, 2);
  const only = await (await get("/v1/findings?tool=gitleaks")).json();
  assert.deepEqual(only.findings.map((f) => f.title), ["leak"]);
  // A clean scan is valid, and closes nothing as fixed.
  const next = await token(3);
  assert.equal((await post("/v1/scans/batch", { ...gitleaks, findings: [], passed: [] }, next)).status, 200);
  assert.equal((await (await post("/v1/scans/complete", { ...gitleaks, expected: 0 }, next)).json()).stale, 1);
  assert.deepEqual((await list("open")).map((f) => f.tool), ["prowler"]);
  assert.equal((await list("fixed")).length, 0);
});

test("the server accepts and refuses exactly what the published schema does", async () => {
  const matches = new Ajv().compile(JSON.parse(readFileSync("schema/scan-batch.schema.json", "utf8")));
  const jwt = await token(1);
  const minimal = { fingerprint: FP(1), check_id: "c", title: "t", severity: "low", resource_uid: "r" };
  const body = (changes = {}) => ({ ...SCOPE, findings: [minimal], passed: [], ...changes });
  const withFinding = (changes) => body({ findings: [{ ...minimal, ...changes }] });
  const good = [body(), body({ findings: [] }), body({ passed: [FP(2)] }), withFinding({ url: "https://x.test/a" }), withFinding({ url: "" }),
    withFinding({ muted: true, categories: ["a"], service: "s", extra: 1 })];
  const bad = [
    body({ format: "atrwall/9" }), body({ format: undefined }), body({ tool: "Bad Tool" }), body({ tool: undefined }), body({ provider: "" }),
    body({ account: "x".repeat(201) }), body({ findings: {} }), body({ passed: ["nope"] }), body({ findings: [null] }), body({ passed: undefined }),
    withFinding({ fingerprint: "ABC" }), withFinding({ title: "" }), withFinding({ title: undefined }), withFinding({ severity: "urgent" }),
    withFinding({ url: "javascript:alert(1)" }), withFinding({ url: "http://x.test" }), withFinding({ muted: "yes" }), withFinding({ muted: null }),
    withFinding({ categories: "a" }), withFinding({ categories: ["x".repeat(201)] }), withFinding({ categories: Array(51).fill("a") }),
    withFinding({ detail: "x".repeat(2001) }), withFinding({ detail: null }), withFinding({ resource_uid: 5 }),
  ];
  for (const [expected, cases] of [[true, good], [false, bad]]) {
    for (const item of cases) {
      const sent = JSON.parse(JSON.stringify(item));
      const label = JSON.stringify(item).slice(0, 300);
      assert.equal(matches(sent), expected, `schema: ${label}`);
      assert.equal((await post("/v1/scans/batch", sent, jwt)).status, expected ? 200 : 400, `server: ${label}`);
    }
  }
});

test("filters by category and first-seen date", async () => {
  await scan(1, [finding(1), finding(2, { categories: ["logging"] })]);
  const count = async (query) => (await (await get(`/v1/findings?${query}`)).json()).findings.length;
  assert.equal(await count("category=internet-exposed"), 1);
  assert.equal(await count("category=internet"), 0);
  assert.equal(await count("since=2020-01-01"), 2);
  assert.equal(await count("since=2999-01-01T00:00:00Z"), 0);
  assert.equal((await get("/v1/findings?since=yesterday")).status, 400);
});

const event = (extra = {}) => ({ rule: "access", action: "log", reason: "not signed in", path: "/admin", ip: "1.1.1.1", count: 1, ...extra });
const events = async (query = "") => (await (await get(`/v1/events?${query}`)).json()).events;

test("guard events are grouped by app, and the app comes from its token", async () => {
  assert.equal((await post("/v1/events", { events: [event({ count: 3 })] }, SHOP)).status, 200);
  assert.equal((await post("/v1/events", { events: [event({ count: 2 }), event({ action: "block", app: "blog" })] }, SHOP)).status, 200);
  assert.equal((await post("/v1/events", { events: [event()] }, BLOG)).status, 200);
  const shop = await events("app=shop&action=log");
  assert.deepEqual(shop.map((e) => [e.path, e.count]), [["/admin", 5]]);
  const { counts } = await (await get("/v1/events/summary")).json();
  assert.deepEqual(counts.map((c) => [c.app, c.action, c.count]).sort(), [["blog", "log", 1], ["shop", "block", 1], ["shop", "log", 5]]);
});

test("event tokens can only write events, and bad events are refused", async () => {
  assert.equal((await post("/v1/events", { events: [event()] }, "x".repeat(32))).status, 401);
  assert.equal((await get("/v1/events", SHOP)).status, 401);
  assert.equal((await post("/v1/scans/batch", {}, SHOP)).status, 401);
  for (const bad of [event({ rule: "x" }), event({ count: 0 }), event({ count: 1.5 }), event({ path: "x".repeat(301) }), event({ ip: 5 }), null]) {
    assert.equal((await post("/v1/events", { events: [bad] }, SHOP)).status, 400);
  }
  assert.equal((await post("/v1/events", { events: Array(101).fill(event()) }, SHOP)).status, 400);
});

test("a flood of different events cannot fill the database", async () => {
  for (let i = 0; i < 25; i++) {
    const batch = Array.from({ length: 100 }, (_, j) => event({ path: `/scan/${i}/${j}` }));
    assert.equal((await post("/v1/events", { events: batch }, SHOP)).status, 200);
  }
  await post("/v1/events", { events: [event({ path: "/scan/0/0" })] }, SHOP);
  const db = await mf.getD1Database("DB");
  const { n, total } = await db.prepare("SELECT count(*) n, sum(count) total FROM guard_events").first();
  assert.ok(n <= 2002, `${n} rows`);
  assert.equal(total, 2501);
  assert.equal((await db.prepare("SELECT count FROM guard_events WHERE path = '/scan/0/0'").first("count")) >= 2, true);
});

test("the daily job deletes only events past the retention period", async () => {
  await post("/v1/events", { events: [event()] }, SHOP);
  const db = await mf.getD1Database("DB");
  await db.prepare("INSERT INTO guard_events SELECT app, '2020-01-01T00', id, rule, action, reason, limit_name, method, path, ip, user_id, tenant, agent, tool, host, count, first_at, last_at FROM guard_events").run();
  const worker = await mf.getWorker();
  await worker.scheduled({ cron: "41 18 * * *" });
  assert.equal(await db.prepare("SELECT count(*) n FROM guard_events").first("n"), 1);
});
