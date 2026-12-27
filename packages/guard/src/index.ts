import { ipKey } from "./ip.js";
import { createOutbound } from "./outbound.js";
import { matches, normalizePath, validatePatterns } from "./path.js";
import { GuardError } from "./types.js";
import type { Context, GuardEvent, GuardOptions, Identity, Limit, Mode, Rule, ToolCall } from "./types.js";

export { cloudflareIp, forwardedIp } from "./ip.js";
export { MemoryStore } from "./memory.js";
export { RedisStore, type RedisStoreOptions } from "./redis.js";
export { createReporter, type ReporterOptions } from "./reporter.js";
export { GuardError } from "./types.js";
export type * from "./types.js";

export interface CheckResult {
  /** Send this instead of running the app. Undefined means carry on. */
  response?: Response;
  /** Set when a rule needed to know who the user is. */
  identity?: Identity | null;
}

export interface Guard {
  /** Check a request without running the app. Checks Content-Length, but cannot count a streamed body. */
  check(request: Request, context?: Context): Promise<CheckResult>;
  /** Wrap a fetch-style handler. Also stops bodies that grow past maxBodyBytes. */
  wrap<Rest extends unknown[]>(
    handler: (request: Request, ...rest: Rest) => Response | Promise<Response>,
    // Loose on purpose: a handler may ignore the env and ctx that the runtime passes.
  ): (request: Request, ...rest: any[]) => Promise<Response>;
  /** fetch that reaches only allowed hosts. */
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
  /** Run an AI agent's tool call if the policy allows it. execute gets the exact arguments that were approved. */
  tool<Args, Result>(call: ToolCall & { args: Args }, execute: (args: Args) => Result | Promise<Result>): Promise<Result>;
}

class BodyTooLarge extends Error {}

function refusal(status: number, error: string, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers },
  });
}

function validate(options: GuardOptions): void {
  const names = new Set<string>();
  for (const limit of options.limits ?? []) {
    validatePatterns(limit.match);
    if (names.has(limit.name)) throw new TypeError(`Duplicate limit name "${limit.name}"`);
    names.add(limit.name);
    if (!(limit.max >= 1) || !(limit.windowSeconds >= 1)) throw new TypeError(`Limit "${limit.name}" needs max and windowSeconds of 1 or more`);
  }
  for (const rule of options.access ?? []) validatePatterns(rule.match);
  validatePatterns(options.canary?.paths ?? []);
  const needsIdentity = options.access?.length || options.limits?.some((limit) => limit.by !== "ip");
  if (needsIdentity && !options.identify) throw new TypeError("identify is required for access rules and for user or tenant limits");
}

export function createGuard(options: GuardOptions): Guard {
  validate(options);
  const { store } = options;
  const modeOf = (rule: Rule): Mode => options.modes?.[rule] ?? options.mode ?? "log";

  /** Report a violation. Returns true when it must also be stopped. */
  function violated(rule: Rule, reason: string, details: Partial<GuardEvent> = {}, context?: Context): boolean {
    const action = modeOf(rule);
    try {
      const sent = options.onEvent?.({ time: new Date().toISOString(), rule, action, reason, ...details });
      if (sent) {
        const settled = Promise.resolve(sent).catch(() => {});
        context?.waitUntil?.(settled);
      }
    } catch {
      // Reporting must never decide whether a request goes through.
    }
    return action === "block";
  }

  async function check(request: Request, context?: Context): Promise<CheckResult> {
    const address = options.clientIp(request);
    const ip = ipKey(address);
    const path = normalizePath(new URL(request.url).pathname);
    const details: Partial<GuardEvent> = { method: request.method, path: path ?? "(invalid)", ip: address ?? "unknown" };
    const stop = (rule: Rule, reason: string, extra?: Partial<GuardEvent>) => violated(rule, reason, { ...details, ...extra }, context);

    if (path === null && stop("request", "path is malformed or disguised")) return { response: refusal(400, "bad request") };

    if (options.canary) {
      const { paths, banSeconds = 0 } = options.canary;
      if (banSeconds > 0 && address) {
        let banned = false;
        try {
          banned = await store.isBanned(ip);
        } catch {
          stop("canary", "store unavailable, ban list not checked");
        }
        if (banned && stop("canary", "address is banned")) return { response: refusal(403, "forbidden") };
      }
      if (path !== null && matches(paths, request, path) && stop("canary", "canary path requested")) {
        // Another site can make a visitor's browser request the canary. Do not let it get them banned.
        const forced = request.headers.get("Sec-Fetch-Site") === "cross-site";
        if (banSeconds > 0 && address && !forced) await store.ban(ip, banSeconds).catch(() => {});
        return { response: refusal(404, "not found") };
      }
    }

    const declared = Number(request.headers.get("Content-Length") ?? 0);
    if (options.maxBodyBytes !== undefined && declared > options.maxBodyBytes && stop("bodySize", "body is too large")) {
      return { response: refusal(413, "body too large") };
    }

    const limits = (options.limits ?? []).filter(
      (limit) => (!limit.methods || limit.methods.includes(request.method)) && matches(limit.match, request, path),
    );
    const overLimit = async (limit: Limit, key: string): Promise<Response | undefined> => {
      try {
        const { count, resetSeconds } = await store.increment(`${limit.name}:${key}`, limit.windowSeconds);
        if (count > limit.max && stop("rateLimit", "too many requests", { limit: limit.name })) {
          return refusal(429, "too many requests", { "Retry-After": String(resetSeconds) });
        }
      } catch {
        const closed = limit.onStoreError === "closed";
        const stopped = stop("rateLimit", `store unavailable, limit ${closed ? "refuses" : "allows"} requests`, { limit: limit.name });
        if (closed && stopped) return refusal(503, "temporarily unavailable");
      }
      return undefined;
    };

    // Address limits run first, so a flood cannot make the app verify endless tokens.
    for (const limit of limits.filter((l) => l.by === "ip")) {
      const response = await overLimit(limit, `ip:${ip}`);
      if (response) return { response };
    }

    const access = (options.access ?? []).filter((rule) => matches(rule.match, request, path));
    const personal = limits.filter((l) => l.by !== "ip");
    if (!access.length && !personal.length) return {};

    let identity: Identity | null = null;
    try {
      identity = (await options.identify!(request)) ?? null;
    } catch {
      stop("access", "identify failed, treated as signed out");
    }
    if (identity) {
      details.user = identity.user;
      if (identity.tenant !== undefined) details.tenant = identity.tenant;
    }

    for (const limit of personal) {
      const id = limit.by === "user" ? identity?.user : identity?.tenant;
      const response = await overLimit(limit, id ? `${limit.by}:${id}` : `ip:${ip}`);
      if (response) return { response, identity };
    }

    for (const rule of access) {
      if (!identity) {
        if (stop("access", "not signed in")) return { response: refusal(401, "sign in required"), identity };
        continue;
      }
      const user = identity;
      if (rule.roles && !rule.roles.some((role) => user.roles?.includes(role)) && stop("access", "missing role")) {
        return { response: refusal(403, "forbidden"), identity };
      }
      if (rule.tenant) {
        const wanted = rule.tenant(request);
        if ((!wanted || wanted !== user.tenant) && stop("access", "wrong tenant")) return { response: refusal(403, "forbidden"), identity };
      }
    }
    return { identity };
  }

  /** Content-Length can be missing or wrong, so count the bytes as the app reads them. */
  function countBody(request: Request, max: number, onExceeded: () => boolean): Request {
    let size = 0;
    let reported = false;
    const counted = request.body!.pipeThrough(
      new TransformStream<Uint8Array, Uint8Array>({
        transform(chunk, controller) {
          size += chunk.byteLength;
          if (size > max && !reported) {
            reported = true;
            if (onExceeded()) return controller.error(new BodyTooLarge());
          }
          controller.enqueue(chunk);
        },
      }),
    );
    return new Request(request, { body: counted, duplex: "half" } as RequestInit);
  }

  function wrap<Rest extends unknown[]>(handler: (request: Request, ...rest: Rest) => Response | Promise<Response>) {
    return async (request: Request, ...args: any[]): Promise<Response> => {
      const rest = args as Rest;
      const context: Context | undefined = args.find((v) => typeof v?.waitUntil === "function");
      const { response } = await check(request, context);
      if (response) return response;
      const max = options.maxBodyBytes;
      if (max === undefined || !request.body) return handler(request, ...rest);

      let stopped = false;
      const declaredTooLarge = Number(request.headers.get("Content-Length") ?? 0) > max;
      const counted = countBody(request, max, () => {
        // Already reported by check(), which let it through in log mode.
        if (declaredTooLarge) return false;
        const details = { method: request.method, path: normalizePath(new URL(request.url).pathname) ?? "(invalid)", ip: options.clientIp(request) ?? "unknown" };
        return (stopped = violated("bodySize", "body is too large", details, context));
      });
      try {
        const result = await handler(counted, ...rest);
        return stopped ? refusal(413, "body too large") : result;
      } catch (error) {
        if (stopped) return refusal(413, "body too large");
        throw error;
      }
    };
  }

  const outbound = createOutbound(
    options.outbound?.allow ?? [],
    options.outbound?.fetch ?? ((request) => globalThis.fetch(request)),
    (reason, url) => violated("outbound", reason, { host: url.host }),
  );

  async function tool<Args, Result>(call: ToolCall & { args: Args }, execute: (args: Args) => Result | Promise<Result>): Promise<Result> {
    // Copies, so the arguments cannot change between approval and execution.
    const args = structuredClone(call.args);
    const { agent, tool: name, identity = null } = call;
    const details: Partial<GuardEvent> = { agent, tool: name };
    if (identity) details.user = identity.user;
    if (identity?.tenant !== undefined) details.tenant = identity.tenant;
    const refuse = (reason: string) => {
      if (violated("tool", reason, details)) throw new GuardError("tool", reason);
    };

    const policy = options.tools;
    const rule = policy && Object.hasOwn(policy.agents, agent) ? policy.agents[agent] : undefined;
    const needsApproval = rule?.needsApproval?.includes(name) ?? false;
    if (!needsApproval && !rule?.allow?.includes(name)) {
      refuse("tool is not allowed for this agent");
      return execute(args);
    }

    if (policy?.maxCallsPerMinute !== undefined) {
      let reason: string | undefined;
      try {
        const key = JSON.stringify([agent, identity?.tenant ?? null, identity?.user ?? null]);
        const { count } = await store.increment(`tool:${key}`, 60);
        if (count > policy.maxCallsPerMinute) reason = "too many tool calls";
      } catch {
        reason = "store unavailable, tool call refused";
      }
      if (reason) refuse(reason);
    }

    if (needsApproval) {
      let approved = false;
      try {
        approved = (await policy?.approve?.({ agent, tool: name, args: structuredClone(args), identity })) === true;
      } catch {
        // An approval that failed is not an approval.
      }
      if (!approved) refuse("tool call was not approved");
    }
    return execute(args);
  }

  return { check, wrap, fetch: outbound, tool };
}
