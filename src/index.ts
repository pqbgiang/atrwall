import { createRemoteJWKSet, jwtVerify } from "jose";
import { deleteOldEvents, eventSummary, importEvents, listEvents } from "./events.js";
import { bearer, HttpError, json, readBody, sameToken } from "./http.js";

interface Env {
  DB: D1Database;
  /** Comma-separated workflow_ref values that may import. */
  ALLOWED_WORKFLOWS: string;
  READ_TOKEN?: string;
  /** JSON object of app name to token, for apps that send guard events. */
  EVENT_TOKENS?: string;
  EVENT_RETENTION_DAYS: string;
  /** Overridden only by tests. */
  OIDC_ISSUER?: string;
  OIDC_JWKS_URL?: string;
}

const AUDIENCE = "atrwall";
const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const STATUSES = ["open", "muted", "fixed", "stale"];
/** Must accept exactly what schema/scan-batch.schema.json accepts. A test compares them. */
const FORMAT = "atrwall/0";
const REQUIRED_TEXT = ["check_id", "title", "resource_uid"];
const OPTIONAL_TEXT = ["service", "region", "resource_type", "detail", "remediation", "url"];

let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

/** Accept only a GitHub-signed token from an allowed workflow on an allowed branch. */
async function verifyWorkflow(request: Request, env: Env): Promise<{ source: string; run: string }> {
  const token = bearer(request);
  const issuer = env.OIDC_ISSUER ?? GITHUB_ISSUER;
  jwks ??= createRemoteJWKSet(new URL(env.OIDC_JWKS_URL ?? `${GITHUB_ISSUER}/.well-known/jwks`));
  let claims;
  try {
    claims = (await jwtVerify(token, jwks, { issuer, audience: AUDIENCE, algorithms: ["RS256"] })).payload;
  } catch {
    throw new HttpError(401, "invalid GitHub token");
  }
  const allowed = env.ALLOWED_WORKFLOWS.split(",").map((s) => s.trim()).filter(Boolean);
  if (typeof claims.workflow_ref !== "string" || !allowed.includes(claims.workflow_ref)) {
    throw new HttpError(403, "workflow not allowed");
  }
  return { source: String(claims.repository), run: `${claims.run_id}-${claims.run_attempt}` };
}

async function verifyReader(request: Request, env: Env): Promise<void> {
  if (!env.READ_TOKEN) throw new HttpError(503, "READ_TOKEN is not configured");
  if (!(await sameToken(bearer(request), env.READ_TOKEN))) throw new HttpError(401, "invalid token");
}

function name(value: unknown, field: string): string {
  if (typeof value !== "string" || !value || value.length > 200) throw new HttpError(400, `invalid ${field}`);
  return value;
}

const isFingerprint = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{32}$/.test(value);

/** Returns the finding with every optional field filled in, or null when it is invalid. */
function parseFinding(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null) return null;
  const f = { muted: false, categories: [], ...Object.fromEntries(OPTIONAL_TEXT.map((k) => [k, ""])), ...value } as Record<string, unknown>;
  const valid =
    isFingerprint(f.fingerprint) &&
    SEVERITIES.includes(f.severity as string) &&
    typeof f.muted === "boolean" &&
    Array.isArray(f.categories) && f.categories.length <= 50 &&
    f.categories.every((c) => typeof c === "string" && c.length <= 200) &&
    [...REQUIRED_TEXT, ...OPTIONAL_TEXT].every((k) => typeof f[k] === "string" && (f[k] as string).length <= 2000) &&
    REQUIRED_TEXT.every((k) => f[k] !== "") &&
    // Dashboards turn this into a link, so never store javascript: or similar.
    (f.url === "" || (f.url as string).startsWith("https://"));
  return valid ? f : null;
}

interface Scope {
  tool: string;
  provider: string;
  account: string;
  scanId: string;
}

function parseScope(body: Record<string, unknown>, source: string, run: string): Scope {
  if (body.format !== FORMAT) throw new HttpError(400, `unsupported format, use ${FORMAT}`);
  if (typeof body.tool !== "string" || !/^[a-z0-9][a-z0-9-]{0,49}$/.test(body.tool)) throw new HttpError(400, "invalid tool");
  const { tool } = body;
  const provider = name(body.provider, "provider");
  const account = name(body.account, "account");
  return { tool, provider, account, scanId: JSON.stringify([source, run, tool, provider, account]) };
}

async function importBatch(request: Request, env: Env): Promise<Response> {
  const { source, run } = await verifyWorkflow(request, env);
  const body = await readBody(request);
  const { tool, provider, account, scanId } = parseScope(body, source, run);
  const { passed } = body;
  if (!Array.isArray(body.findings) || body.findings.length > 500) throw new HttpError(400, "invalid findings");
  const findings = body.findings.map(parseFinding);
  const bad = findings.indexOf(null);
  if (bad !== -1) throw new HttpError(400, `invalid finding at position ${bad}`);
  if (!Array.isArray(passed) || passed.length > 10_000 || !passed.every(isFingerprint)) {
    throw new HttpError(400, "invalid passed");
  }
  const now = new Date().toISOString();

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO scans (id, source, tool, provider, account, started_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
    ).bind(scanId, source, tool, provider, account, now),
    // One JSON parameter per batch keeps this under D1's bound-parameter limit.
    env.DB.prepare(
      `INSERT INTO findings (source, tool, fingerprint, provider, account, check_id, title, severity, service, region,
         resource_uid, resource_type, detail, remediation, url, categories, status, first_seen_at, last_seen_at, last_scan_id)
       SELECT ?1, ?7, value->>'fingerprint', ?2, ?3, value->>'check_id', value->>'title', value->>'severity',
         value->>'service', value->>'region', value->>'resource_uid', value->>'resource_type', value->>'detail',
         value->>'remediation', value->>'url', value->'categories', iif(value->>'muted', 'muted', 'open'), ?4, ?4, ?5
       FROM json_each(?6) WHERE true
       ON CONFLICT (source, tool, provider, account, fingerprint) DO UPDATE SET
         title = excluded.title, severity = excluded.severity, detail = excluded.detail,
         remediation = excluded.remediation, url = excluded.url, categories = excluded.categories, status = excluded.status,
         last_seen_at = excluded.last_seen_at, last_scan_id = excluded.last_scan_id, fixed_at = NULL`,
    ).bind(source, provider, account, now, scanId, JSON.stringify(findings), tool),
    // "Fixed" needs proof: the same check passed on the same resource.
    env.DB.prepare(
      `UPDATE findings SET status = 'fixed', fixed_at = ?1, last_scan_id = ?2
       WHERE source = ?3 AND tool = ?7 AND provider = ?4 AND account = ?5 AND status != 'fixed'
         AND fingerprint IN (SELECT value FROM json_each(?6))`,
    ).bind(now, scanId, source, provider, account, JSON.stringify(passed), tool),
  ]);
  return json({ ok: true });
}

async function completeScan(request: Request, env: Env): Promise<Response> {
  const { source, run } = await verifyWorkflow(request, env);
  const body = await readBody(request);
  const { tool, provider, account, scanId } = parseScope(body, source, run);

  const scan = await env.DB.prepare("SELECT completed_at FROM scans WHERE id = ?1").bind(scanId).first();
  if (!scan) throw new HttpError(409, "no batches received for this scan");
  const received = await env.DB.prepare(
    `SELECT count(*) AS n FROM findings WHERE source = ?1 AND tool = ?5 AND provider = ?2 AND account = ?3
       AND last_scan_id = ?4 AND status IN ('open', 'muted')`,
  ).bind(source, provider, account, scanId, tool).first<number>("n");
  if (received !== body.expected) throw new HttpError(409, `incomplete scan: received ${received}`);

  // Not reported either way: the resource is gone, or the tool could not read it. Never call that fixed.
  const [stale] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE findings SET status = 'stale' WHERE source = ?1 AND tool = ?5 AND provider = ?2 AND account = ?3
         AND last_scan_id != ?4 AND status IN ('open', 'muted')`,
    ).bind(source, provider, account, scanId, tool),
    env.DB.prepare("UPDATE scans SET completed_at = ?1, failed_count = ?2 WHERE id = ?3")
      .bind(new Date().toISOString(), received, scanId),
  ]);
  return json({ ok: true, stale: stale!.meta.changes });
}

async function listFindings(url: URL, env: Env): Promise<Response> {
  const status = url.searchParams.get("status") ?? "open";
  const severity = url.searchParams.get("severity");
  if (!STATUSES.includes(status)) throw new HttpError(400, "invalid status");
  if (severity && !SEVERITIES.includes(severity)) throw new HttpError(400, "invalid severity");
  const limit = Number(url.searchParams.get("limit") ?? 50);
  const offset = Number(url.searchParams.get("offset") ?? 0);
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new HttpError(400, "invalid limit");
  if (!Number.isInteger(offset) || offset < 0) throw new HttpError(400, "invalid offset");

  const since = url.searchParams.get("since");
  if (since && !/^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d{3})?Z)?$/.test(since)) {
    throw new HttpError(400, "invalid since, use 2026-12-27 or 2026-12-27T00:00:00Z");
  }

  const { results } = await env.DB.prepare(
    `SELECT * FROM findings
     WHERE status = ?1 AND (?2 IS NULL OR severity = ?2) AND (?3 IS NULL OR provider = ?3)
       AND (?4 IS NULL OR account = ?4) AND (?7 IS NULL OR first_seen_at >= ?7)
       AND (?9 IS NULL OR tool = ?9)
       AND (?8 IS NULL OR EXISTS (SELECT 1 FROM json_each(categories) WHERE value = ?8))
     ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
       first_seen_at, fingerprint
     LIMIT ?5 OFFSET ?6`,
  ).bind(status, severity, url.searchParams.get("provider"), url.searchParams.get("account"), limit + 1, offset,
    since, url.searchParams.get("category"), url.searchParams.get("tool"))
    .all<Record<string, unknown>>();
  const more = results.length > limit;
  return json({
    findings: results.slice(0, limit).map((row) => ({ ...row, categories: JSON.parse(row.categories as string) })),
    next_offset: more ? offset + limit : null,
  });
}

async function summary(env: Env): Promise<Response> {
  const [counts, scans] = await env.DB.batch([
    env.DB.prepare(
      "SELECT tool, provider, account, status, severity, count(*) AS count FROM findings GROUP BY tool, provider, account, status, severity",
    ),
    env.DB.prepare("SELECT * FROM scans ORDER BY started_at DESC LIMIT 20"),
  ]);
  return json({ counts: counts!.results, recent_scans: scans!.results });
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    try {
      switch (`${request.method} ${url.pathname}`) {
        case "GET /health":
          return json({ ok: true });
        case "POST /v1/scans/batch":
          return await importBatch(request, env);
        case "POST /v1/scans/complete":
          return await completeScan(request, env);
        case "GET /v1/findings":
          await verifyReader(request, env);
          return await listFindings(url, env);
        case "GET /v1/summary":
          await verifyReader(request, env);
          return await summary(env);
        case "POST /v1/events":
          return await importEvents(request, env);
        case "GET /v1/events":
          await verifyReader(request, env);
          return await listEvents(url, env);
        case "GET /v1/events/summary":
          await verifyReader(request, env);
          return await eventSummary(url, env);
        default:
          return json({ error: "not found" }, 404);
      }
    } catch (error) {
      if (error instanceof HttpError) return json({ error: error.message }, error.status);
      console.error(error);
      return json({ error: "internal error" }, 500);
    }
  },

  async scheduled(_controller, env): Promise<void> {
    await deleteOldEvents(env);
  },
} satisfies ExportedHandler<Env>;
