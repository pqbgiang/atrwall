import type { Store } from "./types.js";

/** For one long-running process, and for tests. Not shared between servers or Worker isolates. */
export class MemoryStore implements Store {
  #entries = new Map<string, { count: number; expires: number }>();

  constructor(private readonly maxEntries = 100_000) {}

  #get(key: string) {
    const entry = this.#entries.get(key);
    if (entry && entry.expires > Date.now()) return entry;
    this.#entries.delete(key);
    return undefined;
  }

  #set(key: string, entry: { count: number; expires: number }) {
    if (this.#entries.size >= this.maxEntries) {
      const now = Date.now();
      for (const [k, v] of this.#entries) if (v.expires <= now) this.#entries.delete(k);
      // Still full: refuse, so a flood of new keys cannot push out existing counters.
      if (this.#entries.size >= this.maxEntries) throw new Error("MemoryStore is full");
    }
    this.#entries.set(key, entry);
  }

  async increment(key: string, windowSeconds: number) {
    let entry = this.#get(`c:${key}`);
    if (entry) entry.count++;
    else this.#set(`c:${key}`, (entry = { count: 1, expires: Date.now() + windowSeconds * 1000 }));
    return { count: entry.count, resetSeconds: Math.max(1, Math.ceil((entry.expires - Date.now()) / 1000)) };
  }

  async ban(key: string, seconds: number) {
    this.#set(`b:${key}`, { count: 1, expires: Date.now() + seconds * 1000 });
  }

  async isBanned(key: string) {
    return this.#get(`b:${key}`) !== undefined;
  }
}
