import { bearer, HttpError, json, readBody, sameToken } from "./http.js";

interface EventEnv {
  DB: D1Database;
  EVENT_TOKENS?: string;
  EVENT_RETENTION_DAYS: string;
}

const RULES = ["request", "bodySize", "rateLimit", "canary", "access", "tool", "outbound"];
const ACTIONS = ["log", "block"];
const FIELDS = ["rule", "action", "reason", "limit", "method", "path", "ip", "user", "tenant", "agent", "tool", "host"] as const;
const MAX_EVENTS = 100;
/** Past this, one app's new details for the hour are merged, so an attacker cannot fill the database. */
const MAX_ROWS_PER_HOUR = 2000;

type Group = Record<(typeof FIELDS)[number], string> & { count: number };

/** The app's name comes from its token, so one app cannot report as another. */
async function verifyApp(request: Request, env: EventEnv): Promise<string> {
  const token = bearer(request);
  let apps: [string, unknown][];
  try {
    apps = Object.entries(JSON.parse(env.EVENT_TOKENS ?? "{}") as object);
  } catch {
    throw new HttpError(503, "EVENT_TOKENS is not valid JSON");
  }
  if (!apps.length) throw new HttpError(503, "EVENT_TOKENS is not configured");
  let found: string | undefined;
  for (const [app, expected] of apps) {
    if (typeof expected !== "string" || expected.length < 32) throw new HttpError(503, "EVENT_TOKENS needs tokens of 32 or more characters");
    if (await sameToken(token, expected)) found = app;
  }
  if (found === undefined) throw new HttpError(401, "invalid token");
  return found;
}

function parseGroup(value: unknown): Group {
  if (typeof value !== "object" || value === null) throw new HttpError(400, "invalid event");
  const event = value as Record<string, unknown>;
  const group = { count: event.count } as Group;
  for (const field of FIELDS) {
    const text = event[field] ?? "";
    if (typeof text !== "string" || text.length > 300) throw new HttpError(400, `invalid ${field}`);
    group[field] = text;
  }
  if (!RULES.includes(group.rule) || !ACTIONS.includes(group.action)) throw new HttpError(400, "invalid rule or action");
  if (!Number.isInteger(group.count) || group.count < 1 || group.count > 1_000_000) throw new HttpError(400, "invalid count");
  return group;
}

async function groupId(group: Group): Promise<string> {
  const data = new TextEncoder().encode(JSON.stringify(FIELDS.map((field) => group[field])));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  return [...digest.subarray(0, 16)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function withIds(groups: Group[]): Promise<Map<string, Group>> {
  const byId = new Map<string, Group>();
  for (const group of groups) {
    const id = await groupId(group);
    const same = byId.get(id);
    if (same) same.count += group.count;
    else byId.set(id, group);
  }
  return byId;
}

export async function importEvents(request: Request, env: EventEnv): Promise<Response> {
  const app = await verifyApp(request, env);
  const { events } = await readBody(request);
  if (!Array.isArray(events) || !events.length || events.length > MAX_EVENTS) throw new HttpError(400, "invalid events");
  let groups = await withIds(events.map(parseGroup));

  // Server time, because an app's clock can be wrong.
  const now = new Date().toISOString();
  const hour = now.slice(0, 13);
  const [size, known] = await env.DB.batch([
    env.DB.prepare("SELECT count(*) AS n FROM guard_events WHERE app = ?1 AND hour = ?2").bind(app, hour),
    env.DB.prepare("SELECT id FROM guard_events WHERE app = ?1 AND hour = ?2 AND id IN (SELECT value FROM json_each(?3))")
      .bind(app, hour, JSON.stringify([...groups.keys()])),
  ]);
  if ((size!.results[0] as { n: number }).n >= MAX_ROWS_PER_HOUR) {
    const existing = new Set((known!.results as { id: string }[]).map((row) => row.id));
    groups = await withIds([...groups].map(([id, group]) => {
      if (existing.has(id)) return group;
      const merged = Object.fromEntries(FIELDS.map((field) => [field, ""])) as unknown as Group;
      return { ...merged, rule: group.rule, action: group.action, reason: "too many different events, details dropped", count: group.count };
    }));
  }

  await env.DB.prepare(
    `INSERT INTO guard_events (app, hour, id, rule, action, reason, limit_name, method, path, ip, user_id, tenant, agent, tool, host,
       count, first_at, last_at)
     SELECT ?1, ?2, value->>'id', value->>'rule', value->>'action', value->>'reason', value->>'limit', value->>'method', value->>'path',
       value->>'ip', value->>'user', value->>'tenant', value->>'agent', value->>'tool', value->>'host', value->>'count', ?3, ?3
     FROM json_each(?4) WHERE true
     ON CONFLICT (app, hour, id) DO UPDATE SET count = count + excluded.count, last_at = excluded.last_at`,
  ).bind(app, hour, now, JSON.stringify([...groups].map(([id, group]) => ({ ...group, id })))).run();
  return json({ ok: true });
}

function filters(url: URL) {
  const hours = Number(url.searchParams.get("hours") ?? 24);
  if (!Number.isInteger(hours) || hours < 1 || hours > 2160) throw new HttpError(400, "invalid hours");
  const rule = url.searchParams.get("rule");
  const action = url.searchParams.get("action");
  if (rule && !RULES.includes(rule)) throw new HttpError(400, "invalid rule");
  if (action && !ACTIONS.includes(action)) throw new HttpError(400, "invalid action");
  const from = new Date(Date.now() - hours * 3_600_000).toISOString().slice(0, 13);
  return {
    where: "hour >= ?1 AND (?2 IS NULL OR app = ?2) AND (?3 IS NULL OR rule = ?3) AND (?4 IS NULL OR action = ?4)",
    values: [from, url.searchParams.get("app"), rule, action],
  };
}

export async function listEvents(url: URL, env: EventEnv): Promise<Response> {
  const { where, values } = filters(url);
  const limit = Number(url.searchParams.get("limit") ?? 50);
  const offset = Number(url.searchParams.get("offset") ?? 0);
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new HttpError(400, "invalid limit");
  if (!Number.isInteger(offset) || offset < 0) throw new HttpError(400, "invalid offset");
  const { results } = await env.DB.prepare(
    `SELECT * FROM guard_events WHERE ${where} ORDER BY last_at DESC, app, id LIMIT ?5 OFFSET ?6`,
  ).bind(...values, limit + 1, offset).all();
  return json({ events: results.slice(0, limit), next_offset: results.length > limit ? offset + limit : null });
}

export async function eventSummary(url: URL, env: EventEnv): Promise<Response> {
  const { where, values } = filters(url);
  const { results } = await env.DB.prepare(
    `SELECT app, rule, action, sum(count) AS count, max(last_at) AS last_at FROM guard_events
     WHERE ${where} GROUP BY app, rule, action ORDER BY count DESC`,
  ).bind(...values).all();
  return json({ counts: results });
}

export async function deleteOldEvents(env: EventEnv): Promise<void> {
  const days = Number(env.EVENT_RETENTION_DAYS);
  if (!(days >= 1)) throw new Error("EVENT_RETENTION_DAYS must be 1 or more");
  const before = new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 13);
  await env.DB.prepare("DELETE FROM guard_events WHERE hour < ?1").bind(before).run();
}
