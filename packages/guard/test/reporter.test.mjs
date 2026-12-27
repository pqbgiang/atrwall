import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { after, before, test } from "node:test";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { createReporter } from "../dist/index.js";

const event = (extra = {}) => ({ time: "t", rule: "access", action: "log", reason: "not signed in", path: "/admin", ...extra });
function make(options = {}) {
  const sent = [];
  const report = createReporter({
    url: "https://atrwall.test", token: "secret", flushSeconds: 0.02,
    fetch: async (r) => { sent.push({ auth: r.headers.get("Authorization"), url: r.url, ...(await r.json()) }); return new Response("{}"); }, ...options,
  });
  return { report, sent };
}

test("equal events are sent once with a count", async () => {
  const { report, sent } = make();
  const flushed = report(event());
  for (let i = 0; i < 9; i++) assert.equal(report(event({ time: String(i) })), undefined);
  report(event({ path: "/other" }));
  await flushed;
  assert.deepEqual(sent, [{ auth: "Bearer secret", url: "https://atrwall.test/v1/events", events: [
    { rule: "access", action: "log", reason: "not signed in", path: "/admin", count: 10 },
    { rule: "access", action: "log", reason: "not signed in", path: "/other", count: 1 },
  ] }]);
  await report(event());
  assert.equal(sent.length, 2);
});

test("a flood stays within one batch and keeps the total", async () => {
  const { report, sent } = make();
  const flushed = report(event({ path: "/0" }));
  for (let i = 1; i < 5000; i++) report(event({ path: `/${i}` }));
  await flushed;
  assert.ok(sent[0].events.length <= 100);
  assert.equal(sent[0].events.reduce((n, e) => n + e.count, 0), 5000);
});

test("delivery failures are reported, never thrown", async () => {
  for (const fetch of [async () => new Response("", { status: 500 }), async () => { throw new Error("down"); }]) {
    const errors = [];
    await make({ fetch, onError: (e) => errors.push(e) }).report(event());
    assert.equal(errors.length, 1);
  }
  assert.throws(() => make({ url: "http://atrwall.test" }), TypeError);
});

const SCRIPT = `
import { cloudflareIp, createGuard, createReporter, MemoryStore } from "./dist/index.js";
const onEvent = createReporter({ url: "https://atrwall.test", token: "t", flushSeconds: 0.3 });
const guard = createGuard({ mode: "block", clientIp: cloudflareIp, store: new MemoryStore(), identify: () => null, access: [{ match: "/admin" }], onEvent });
export default { fetch: guard.wrap(() => new Response("ok")) };`;
const received = [];
let mf;
before(async () => {
  const bundle = await build({ stdin: { contents: SCRIPT, resolveDir: fileURLToPath(new URL("..", import.meta.url)) }, bundle: true, format: "esm", write: false });
  mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text, compatibilityDate: "2026-12-01",
    outboundService: async (request) => { received.push(...(await request.json()).events); return new Response("{}"); },
  }));
});
after(() => mf?.dispose());

test("in the Workers runtime, many requests become one delivery and replies do not wait", async () => {
  const hit = async () => (await mf.dispatchFetch("http://w/admin", { headers: { "CF-Connecting-IP": "1.1.1.1" } })).status;
  await mf.dispatchFetch("http://w/");
  const started = Date.now();
  const statuses = await Promise.all(Array.from({ length: 20 }, hit));
  assert.ok(Date.now() - started < 290);
  assert.ok(statuses.every((s) => s === 401));
  await new Promise((r) => setTimeout(r, 900));
  assert.deepEqual(received.map((e) => [e.path, e.count]), [["/admin", 20]]);
  await hit();
  await new Promise((r) => setTimeout(r, 900));
  assert.equal(received.length, 2);
});
