import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { after, before, beforeEach, test } from "node:test";
import { build } from "esbuild";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const WORKFLOW = "me/repo/.github/workflows/scan.yml@refs/heads/main";
const ISSUER = "https://issuer.test";
const SCOPE = { provider: "aws", account: "123" };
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
      ALLOWED_WORKFLOWS: WORKFLOW, READ_TOKEN: "reader", OIDC_ISSUER: ISSUER,
      OIDC_JWKS_URL: `http://127.0.0.1:${jwksServer.address().port}/`,
    },
  }));
  const db = await mf.getD1Database("DB");
  const sql = readFileSync("migrations/0001_init.sql", "utf8").replace(/--.*$/gm, "");
  for (const statement of sql.split(";")) if (statement.trim()) await db.prepare(statement).run();
});
after(async () => { await mf?.dispose(); jwksServer?.close(); });
beforeEach(async () => {
  const db = await mf.getD1Database("DB");
  await db.batch([db.prepare("DELETE FROM findings"), db.prepare("DELETE FROM scans")]);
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
  const other = { provider: "aws", account: "999" };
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

test("filters by category and first-seen date", async () => {
  await scan(1, [finding(1), finding(2, { categories: ["logging"] })]);
  const count = async (query) => (await (await get(`/v1/findings?${query}`)).json()).findings.length;
  assert.equal(await count("category=internet-exposed"), 1);
  assert.equal(await count("category=internet"), 0);
  assert.equal(await count("since=2020-01-01"), 2);
  assert.equal(await count("since=2999-01-01T00:00:00Z"), 0);
  assert.equal((await get("/v1/findings?since=yesterday")).status, 400);
});
