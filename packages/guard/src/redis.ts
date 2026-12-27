import type { Store } from "./types.js";

// One script, so a crash cannot leave a counter that never expires.
const INCREMENT = `local n = redis.call('INCR', KEYS[1])
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) ttl = tonumber(ARGV[1]) end
return {n, ttl}`;
const BAN = `redis.call('SET', KEYS[1], '1', 'PX', ARGV[1]) return 1`;
const READ = `return redis.call('EXISTS', KEYS[1])`;

export interface RedisStoreOptions {
  /** Default "guard:". */
  prefix?: string;
  /** Give up after this long, so a hung Redis counts as down. Default 500. */
  timeoutMs?: number;
}

/**
 * Exact counts shared by many servers. Pass a function that runs a Lua script with your client:
 *   ioredis:     (script, key, args) => redis.eval(script, 1, key, ...args)
 *   node-redis:  (script, key, args) => redis.eval(script, { keys: [key], arguments: args })
 *   Upstash:     (script, key, args) => redis.eval(script, [key], args)
 */
export class RedisStore implements Store {
  readonly #prefix: string;
  readonly #timeoutMs: number;

  constructor(
    private readonly run: (script: string, key: string, args: string[]) => Promise<unknown>,
    options: RedisStoreOptions = {},
  ) {
    this.#prefix = options.prefix ?? "guard:";
    this.#timeoutMs = options.timeoutMs ?? 500;
  }

  async #eval(script: string, key: string, args: string[]): Promise<unknown> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("Redis timed out")), this.#timeoutMs);
    });
    try {
      return await Promise.race([this.run(script, this.#prefix + key, args), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  async increment(key: string, windowSeconds: number) {
    const reply = await this.#eval(INCREMENT, `c:${key}`, [String(Math.ceil(windowSeconds * 1000))]);
    const [count, ttl] = Array.isArray(reply) ? reply.map(Number) : [];
    if (!count || ttl === undefined || Number.isNaN(ttl)) throw new Error("Unexpected Redis reply");
    return { count, resetSeconds: Math.max(1, Math.ceil(ttl / 1000)) };
  }

  async ban(key: string, seconds: number) {
    await this.#eval(BAN, `b:${key}`, [String(Math.ceil(seconds * 1000))]);
  }

  async isBanned(key: string) {
    return Number(await this.#eval(READ, `b:${key}`, [])) === 1;
  }
}
