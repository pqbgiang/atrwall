import { createRemoteJWKSet, jwtVerify } from "jose";

interface Env {
  DB: D1Database;
  /** Comma-separated workflow_ref values that may import. */
  ALLOWED_WORKFLOWS: string;
  READ_TOKEN?: string;
  /** Overridden only by tests. */
  OIDC_ISSUER?: string;
  OIDC_JWKS_URL?: string;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

const AUDIENCE = "atrwall";
const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const MAX_BODY_BYTES = 2_000_000;
const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
const STATUSES = ["open", "muted", "fixed", "stale"];
const FINDING_TEXT_FIELDS = [
  "check_id", "title", "service", "region", "resource_uid", "resource_type", "detail", "remediation",
];

let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

function json(body: unknown, status = 200): Response {
  return Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}

function bearer(request: Request): string {
  const match = /^Bearer (\S+)$/.exec(request.headers.get("Authorization") ?? "");
  if (!match) throw new HttpError(401, "missing bearer token");
  return match[1]!;
}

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
  const encoder = new TextEncoder();
  const [given, expected] = await Promise.all(
    [bearer(request), env.READ_TOKEN].map((s) => crypto.subtle.digest("SHA-256", encoder.encode(s))),
  );
  if (!crypto.subtle.timingSafeEqual(given!, expected!)) throw new HttpError(401, "invalid token");
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
  if (Number(request.headers.get("Content-Length") ?? 0) > MAX_BODY_BYTES) throw new HttpError(413, "body too large");
  const raw = await request.arrayBuffer();
  if (raw.byteLength > MAX_BODY_BYTES) throw new HttpError(413, "body too large");
  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw new HttpError(400, "expected an object");
  return body as Record<string, unknown>;
}

function name(value: unknown, field: string): string {
  if (typeof value !== "string" || !value || value.length > 200) throw new HttpError(400, `invalid ${field}`);
  return value;
}

const isFingerprint = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{32}$/.test(value);

function validFinding(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const f = value as Record<string, unknown>;
  return (
    isFingerprint(f.fingerprint) &&
    SEVERITIES.includes(f.severity as string) &&
    typeof f.muted === "boolean" &&
    Array.isArray(f.categories) && f.categories.every((c) => typeof c === "string") &&
    FINDING_TEXT_FIELDS.every((k) => typeof f[k] === "string" && (f[k] as string).length <= 2000)
  );
}

async function importBatch(request: Request, env: Env): Promise<Response> {
  const { source, run } = await verifyWorkflow(request, env);
  const body = await readBody(request);
  const provider = name(body.provider, "provider");
  const account = name(body.account, "account");
  const { findings, passed } = body;
  if (!Array.isArray(findings) || findings.length > 500 || !findings.every(validFinding)) {
    throw new HttpError(400, "invalid findings");
  }
  if (!Array.isArray(passed) || passed.length > 10_000 || !passed.every(isFingerprint)) {
    throw new HttpError(400, "invalid passed");
  }
  const scanId = `${source}:${run}:${provider}:${account}`;
  const now = new Date().toISOString();

  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO scans (id, source, provider, account, started_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
    ).bind(scanId, source, provider, account, now),
    // One JSON parameter per batch keeps this under D1's bound-parameter limit.
    env.DB.prepare(
      `INSERT INTO findings (source, fingerprint, provider, account, check_id, title, severity, service, region,
         resource_uid, resource_type, detail, remediation, categories, status, first_seen_at, last_seen_at, last_scan_id)
       SELECT ?1, value->>'fingerprint', ?2, ?3, value->>'check_id', value->>'title', value->>'severity',
         value->>'service', value->>'region', value->>'resource_uid', value->>'resource_type', value->>'detail',
         value->>'remediation', value->'categories', iif(value->>'muted', 'muted', 'open'), ?4, ?4, ?5
       FROM json_each(?6) WHERE true
       ON CONFLICT (source, fingerprint) DO UPDATE SET
         title = excluded.title, severity = excluded.severity, detail = excluded.detail,
         remediation = excluded.remediation, categories = excluded.categories, status = excluded.status,
         last_seen_at = excluded.last_seen_at, last_scan_id = excluded.last_scan_id, fixed_at = NULL`,
    ).bind(source, provider, account, now, scanId, JSON.stringify(findings)),
    // "Fixed" needs proof: the same check passed on the same resource.
    env.DB.prepare(
      `UPDATE findings SET status = 'fixed', fixed_at = ?1, last_scan_id = ?2
       WHERE source = ?3 AND provider = ?4 AND account = ?5 AND status != 'fixed'
         AND fingerprint IN (SELECT value FROM json_each(?6))`,
    ).bind(now, scanId, source, provider, account, JSON.stringify(passed)),
  ]);
  return json({ ok: true });
}

async function completeScan(request: Request, env: Env): Promise<Response> {
  const { source, run } = await verifyWorkflow(request, env);
  const body = await readBody(request);
  const provider = name(body.provider, "provider");
  const account = name(body.account, "account");
  const scanId = `${source}:${run}:${provider}:${account}`;

  const scan = await env.DB.prepare("SELECT completed_at FROM scans WHERE id = ?1").bind(scanId).first();
  if (!scan) throw new HttpError(409, "no batches received for this scan");
  const received = await env.DB.prepare(
    `SELECT count(*) AS n FROM findings WHERE source = ?1 AND provider = ?2 AND account = ?3
       AND last_scan_id = ?4 AND status IN ('open', 'muted')`,
  ).bind(source, provider, account, scanId).first<number>("n");
  if (received !== body.expected) throw new HttpError(409, `incomplete scan: received ${received}`);

  // Not reported either way: resource deleted, or Prowler could not read it. Never call that fixed.
  const [stale] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE findings SET status = 'stale' WHERE source = ?1 AND provider = ?2 AND account = ?3
         AND last_scan_id != ?4 AND status IN ('open', 'muted')`,
    ).bind(source, provider, account, scanId),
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
       AND (?8 IS NULL OR EXISTS (SELECT 1 FROM json_each(categories) WHERE value = ?8))
     ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
       first_seen_at, fingerprint
     LIMIT ?5 OFFSET ?6`,
  ).bind(status, severity, url.searchParams.get("provider"), url.searchParams.get("account"), limit + 1, offset,
    since, url.searchParams.get("category"))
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
      "SELECT provider, account, status, severity, count(*) AS count FROM findings GROUP BY provider, account, status, severity",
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
        default:
          return json({ error: "not found" }, 404);
      }
    } catch (error) {
      if (error instanceof HttpError) return json({ error: error.message }, error.status);
      console.error(error);
      return json({ error: "internal error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
