import type { Store } from "./types.js";

// Only the parts used here, so the package needs no Cloudflare types.
interface Stub {
  fetch(input: string, init?: { method: string; body: string }): Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;
}
interface Namespace {
  idFromName(name: string): unknown;
  get(id: any): Stub;
}
interface State {
  storage: {
    get<T>(key: string): Promise<T | undefined>;
    put<T>(key: string, value: T): Promise<void>;
    deleteAll(): Promise<void>;
    setAlarm(time: number): Promise<void>;
  };
}
interface Entry {
  count: number;
  expires: number;
}

/** Durable Object that holds one counter or ban. Export it from your Worker and add a binding and migration. */
export class GuardCounter {
  constructor(private readonly state: State) {}

  async fetch(request: Request): Promise<Response> {
    const { action, seconds } = (await request.json()) as { action: string; seconds: number };
    const now = Date.now();
    const saved = await this.state.storage.get<Entry>("entry");
    const live = saved && saved.expires > now ? saved : undefined;
    if (action === "read") return Response.json({ active: live !== undefined });

    // A window keeps its first expiry. A ban always starts again.
    const keep = action === "increment" ? live : undefined;
    const entry: Entry = { count: (keep?.count ?? 0) + 1, expires: keep?.expires ?? now + seconds * 1000 };
    await this.state.storage.put("entry", entry);
    if (!keep) await this.state.storage.setAlarm(entry.expires + 1000);
    return Response.json({ count: entry.count, resetSeconds: Math.max(1, Math.ceil((entry.expires - now) / 1000)) });
  }

  async alarm(): Promise<void> {
    const saved = await this.state.storage.get<Entry>("entry");
    if (saved && saved.expires > Date.now()) await this.state.storage.setAlarm(saved.expires + 1000);
    else await this.state.storage.deleteAll();
  }
}

/** Exact counts shared by every Worker isolate. Costs one Durable Object request per check. */
export class DurableObjectStore implements Store {
  constructor(private readonly namespace: Namespace) {}

  async #call(key: string, action: string, seconds = 0): Promise<any> {
    const stub = this.namespace.get(this.namespace.idFromName(key));
    const response = await stub.fetch("https://guard/", { method: "POST", body: JSON.stringify({ action, seconds }) });
    if (!response.ok) throw new Error(`GuardCounter returned ${response.status}`);
    return response.json();
  }

  increment(key: string, windowSeconds: number): Promise<{ count: number; resetSeconds: number }> {
    return this.#call(`c:${key}`, "increment", windowSeconds);
  }

  async ban(key: string, seconds: number): Promise<void> {
    await this.#call(`b:${key}`, "ban", seconds);
  }

  async isBanned(key: string): Promise<boolean> {
    return (await this.#call(`b:${key}`, "read")).active;
  }
}
