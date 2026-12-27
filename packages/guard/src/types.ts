export type Mode = "log" | "block";
export type Rule = "request" | "bodySize" | "rateLimit" | "canary" | "access" | "tool" | "outbound";

/** Never contains query strings, headers, bodies or tool arguments. */
export interface GuardEvent {
  time: string;
  rule: Rule;
  /** "log" means the request was allowed only because the rule is in log mode. */
  action: Mode;
  reason: string;
  method?: string;
  path?: string;
  ip?: string;
  user?: string;
  tenant?: string;
  limit?: string;
  agent?: string;
  tool?: string;
  host?: string;
}

export interface Identity {
  user: string;
  tenant?: string;
  roles?: readonly string[];
}

/** Shared state. Use one that every instance of the app can reach. */
export interface Store {
  /** Add one to a counter that resets after windowSeconds. */
  increment(key: string, windowSeconds: number): Promise<{ count: number; resetSeconds: number }>;
  ban(key: string, seconds: number): Promise<void>;
  isBanned(key: string): Promise<boolean>;
}

export interface Context {
  /** Keeps async event delivery alive on Workers and Vercel. */
  waitUntil?(promise: Promise<unknown>): void;
}

/** "/admin" matches that path, "/admin/*" also matches everything under it. */
export type Match = string | readonly string[] | ((request: Request) => boolean);

export interface Limit {
  name: string;
  match: Match;
  methods?: readonly string[];
  /** "user" and "tenant" fall back to the IP address for signed-out requests. */
  by: "ip" | "user" | "tenant";
  max: number;
  windowSeconds: number;
  /** When the store is down: "open" allows the request (default), "closed" refuses it. Use "closed" for login. */
  onStoreError?: "open" | "closed";
}

export interface AccessRule {
  match: Match;
  /** The user needs at least one of these. Omit to require only a signed-in user. */
  roles?: readonly string[];
  /** Return the tenant the request is asking for. It must equal the signed-in user's tenant. */
  tenant?: (request: Request) => string | null | undefined;
}

export interface ToolCall {
  agent: string;
  tool: string;
  args: unknown;
  identity?: Identity | null;
}

export interface AgentRule {
  /** Tools the agent may call freely. */
  allow?: readonly string[];
  /** Tools that need a yes from approve() on every call. */
  needsApproval?: readonly string[];
}

export interface ToolOptions {
  agents: Readonly<Record<string, AgentRule>>;
  /** Ask a person. Anything but true, including an error, is a no. */
  approve?: (call: ToolCall) => Promise<boolean>;
  /** Per agent and user. Calls are refused when the store is down. */
  maxCallsPerMinute?: number;
}

export interface GuardOptions {
  /** Applies to every rule not listed in modes. Default "log": report, but change nothing. */
  mode?: Mode;
  modes?: Partial<Record<Rule, Mode>>;
  /** Only read headers your own proxy sets. See cloudflareIp and forwardedIp. */
  clientIp: (request: Request) => string | null;
  store: Store;
  /** Verify the session or token. Return null when signed out. */
  identify?: (request: Request) => Promise<Identity | null> | Identity | null;
  maxBodyBytes?: number;
  limits?: readonly Limit[];
  access?: readonly AccessRule[];
  canary?: {
    /** Paths no real user or page ever requests. Keep them out of public code. */
    paths: readonly string[];
    /** Refuse the address for this long afterwards. Default 0, because offices share addresses. */
    banSeconds?: number;
  };
  tools?: ToolOptions;
  /** Hosts that guard.fetch may reach: "api.example.com", "*.example.com" or "host:8443". */
  outbound?: { allow: readonly string[]; fetch?: (request: Request) => Promise<Response> };
  onEvent?: (event: GuardEvent) => void | Promise<void>;
}

/** Thrown by guard.fetch and guard.tool when a call is refused. */
export class GuardError extends Error {
  constructor(readonly rule: Rule, readonly reason: string) {
    super(`Blocked by guard: ${reason}`);
    this.name = "GuardError";
  }
}
