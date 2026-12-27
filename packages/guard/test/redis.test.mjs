import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { after, before, test } from "node:test";
import { Redis } from "ioredis";
import { createClient } from "redis";
import { RedisStore } from "../dist/index.js";

const PORT = 6399;
const missing = spawnSync("redis-server", ["--version"]).error !== undefined;
// CI installs Redis, so it must never skip these.
if (missing && process.env.CI) throw new Error("redis-server is not installed");
const skip = missing && "redis-server is not installed";
let server, io, node, stores;

before(async () => {
  if (skip) return;
  server = spawn("redis-server", ["--port", String(PORT), "--save", "", "--appendonly", "no"], { stdio: "ignore" });
  io = new Redis(PORT);
  io.on("error", () => {});
  node = createClient({ url: `redis://127.0.0.1:${PORT}` });
  node.on("error", () => {});
  await io.ping();
  await node.connect();
  // These two lines are the ones in the documentation.
  stores = {
    ioredis: new RedisStore((script, key, args) => io.eval(script, 1, key, ...args), { prefix: "a:" }),
    "node-redis": new RedisStore((script, key, args) => node.eval(script, { keys: [key], arguments: args }), { prefix: "b:" }),
  };
});
after(() => { io?.disconnect(); node?.destroy(); server?.kill(); });

test("counts exactly under load, and resets", { skip }, async () => {
  for (const [name, store] of Object.entries(stores)) {
    const counts = await Promise.all(Array.from({ length: 50 }, () => store.increment("x", 1).then((r) => r.count)));
    assert.deepEqual(counts.sort((a, b) => a - b), Array.from({ length: 50 }, (_, i) => i + 1), name);
    assert.equal((await store.increment("x", 1)).resetSeconds, 1);
  }
  await new Promise((r) => setTimeout(r, 1100));
  for (const store of Object.values(stores)) assert.equal((await store.increment("x", 1)).count, 1);
});

test("bans expire, and a counter without an expiry is repaired", { skip }, async () => {
  for (const store of Object.values(stores)) {
    assert.equal(await store.isBanned("ip"), false);
    await store.ban("ip", 0.3);
    assert.equal(await store.isBanned("ip"), true);
  }
  await new Promise((r) => setTimeout(r, 400));
  for (const store of Object.values(stores)) assert.equal(await store.isBanned("ip"), false);
  await io.set("a:c:stuck", 7);
  assert.equal((await stores.ioredis.increment("stuck", 60)).resetSeconds, 60);
});

test("a hung or odd Redis is an error, so the limit's failure rule applies", async () => {
  await assert.rejects(new RedisStore(() => new Promise(() => {}), { timeoutMs: 20 }).increment("x", 1), /timed out/);
  await assert.rejects(new RedisStore(async () => "OK").increment("x", 1), /Unexpected/);
});
