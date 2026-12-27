import type { GuardEvent } from "./types.js";

export interface ReporterOptions {
  /** Your atrwall address, such as "https://atrwall.example.com". */
  url: string;
  /** This app's token from atrwall's EVENT_TOKENS secret. */
  token: string;
  /** Collect events for this long before sending. Default 5, at most 20. */
  flushSeconds?: number;
  fetch?: (request: Request) => Promise<Response>;
  /** Called when a batch could not be delivered. */
  onError?: (error: unknown) => void;
}

const MAX_GROUPS = 100;
const FIELDS = ["rule", "action", "reason", "limit", "method", "path", "ip", "user", "tenant", "agent", "tool", "host"] as const;

/**
 * Returns an onEvent function that sends events to atrwall. Equal events are sent once with a count,
 * so an attack costs a few requests, not one per blocked request.
 * Create it once, outside the request handler. Otherwise nothing can be grouped.
 */
export function createReporter(options: ReporterOptions): (event: GuardEvent) => void | Promise<void> {
  const endpoint = new URL("/v1/events", options.url);
  if (endpoint.protocol !== "https:") throw new TypeError("url must start with https://");
  const send = options.fetch ?? ((request) => globalThis.fetch(request));
  const wait = Math.min(options.flushSeconds ?? 5, 20) * 1000;
  let groups = new Map<string, Record<string, string | number>>();
  let flushStarted = 0;

  async function flush(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, wait));
    const batch = [...groups.values()];
    groups = new Map();
    flushStarted = 0;
    if (!batch.length) return;
    try {
      const response = await send(
        new Request(endpoint, {
          method: "POST",
          headers: { Authorization: `Bearer ${options.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ events: batch }),
          signal: AbortSignal.timeout(5000),
        }),
      );
      await response.body?.cancel();
      if (!response.ok) throw new Error(`atrwall returned ${response.status}`);
    } catch (error) {
      // Not retried: a failing collector must not add load or memory use during an attack.
      options.onError?.(error);
    }
  }

  function add(fields: Record<string, string>): void {
    const key = JSON.stringify(fields);
    const group = groups.get(key);
    if (group) group.count = Number(group.count) + 1;
    else groups.set(key, { ...fields, count: 1 });
  }

  return (event) => {
    const fields: Record<string, string> = {};
    for (const name of FIELDS) {
      const value = event[name];
      if (value) fields[name] = value.slice(0, 300);
    }
    // Leave room for the "(other)" groups, which are few because rules and reasons are fixed.
    const other = { rule: event.rule, action: event.action, reason: event.reason, path: "(other)" };
    if (groups.size < MAX_GROUPS - 30 || groups.has(JSON.stringify(fields))) add(fields);
    else if (groups.size < MAX_GROUPS || groups.has(JSON.stringify(other))) add(other);

    // On Workers, the request that started a flush can end early. Start again if one never finished.
    const now = Date.now();
    if (flushStarted && now - flushStarted < wait + 10_000) return;
    flushStarted = now;
    return flush();
  };
}
