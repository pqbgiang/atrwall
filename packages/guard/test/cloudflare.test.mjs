import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { after, before, test } from "node:test";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";

const SCRIPT = `
import { cloudflareIp, createGuard } from "./dist/index.js";
import { DurableObjectStore, GuardCounter } from "./dist/cloudflare.js";
export { GuardCounter };
export default {
  fetch(request, env, ctx) {
    const guard = createGuard({
      mode: "block", clientIp: cloudflareIp, store: new DurableObjectStore(env.GUARD), maxBodyBytes: 5,
      canary: { paths: ["/trap"], banSeconds: 60 },
      limits: [{ name: "api", match: "/api", by: "ip", max: 10, windowSeconds: 60 }, { name: "short", match: "/short", by: "ip", max: 1, windowSeconds: 1 }],
    });
    return guard.wrap(async (r) => new Response(await r.text()))(request, env, ctx);
  },
};`;
let mf;
before(async () => {
  const bundle = await build({
    stdin: { contents: SCRIPT, resolveDir: fileURLToPath(new URL("..", import.meta.url)) }, bundle: true, format: "esm", write: false,
  });
  mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text, compatibilityDate: "2026-12-01", durableObjects: { GUARD: "GuardCounter" },
  }));
});
after(() => mf?.dispose());
const send = async (path, ip, init) => (await mf.dispatchFetch(`http://w${path}`, { headers: { "CF-Connecting-IP": ip }, ...init })).status;

test("concurrent requests are counted exactly", async () => {
  const results = await Promise.all(Array.from({ length: 30 }, () => send("/api", "1.1.1.1")));
  assert.equal(results.filter((s) => s === 200).length, 10);
  assert.equal(await send("/api", "2.2.2.2"), 200);
});

test("windows reset, bans last, and streamed bodies are limited", async () => {
  assert.equal(await send("/short", "3.3.3.3"), 200);
  assert.equal(await send("/short", "3.3.3.3"), 429);
  await new Promise((r) => setTimeout(r, 1100));
  assert.equal(await send("/short", "3.3.3.3"), 200);
  assert.equal(await send("/trap", "4.4.4.4"), 404);
  assert.equal(await send("/", "4.4.4.4"), 403);
  assert.equal(await send("/", "5.5.5.5", { method: "POST", body: "12345" }), 200);
  assert.equal(await send("/", "5.5.5.5", { method: "POST", body: new Blob(["123456"]).stream(), duplex: "half" }), 413);
});
