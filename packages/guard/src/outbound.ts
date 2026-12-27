import { GuardError } from "./types.js";

const MAX_REDIRECTS = 5;

function parseRule(rule: string): (url: URL) => boolean {
  const match = /^(\*\.)?([a-z0-9.-]+|\[[0-9a-f:.]+\])(?::(\d+))?$/.exec(rule.toLowerCase());
  if (!match) throw new TypeError(`Invalid outbound host "${rule}"`);
  const [, wildcard, host, port = "443"] = match;
  return (url) => {
    const name = url.hostname.replace(/\.$/, "");
    return (url.port || "443") === port && (wildcard ? name.endsWith(`.${host}`) : name === host);
  };
}

/** Every hop is checked, so an allowed host cannot redirect the app to a blocked one. */
export function createOutbound(
  allow: readonly string[],
  send: (request: Request) => Promise<Response>,
  /** Returns true when the call must be refused. */
  refuse: (reason: string, url: URL) => boolean,
): (input: Request | string | URL, init?: RequestInit) => Promise<Response> {
  const rules = allow.map(parseRule);
  const check = (url: URL) => {
    const reason = url.protocol !== "https:" ? "outbound call is not https" : "outbound host is not allowed";
    if (url.protocol === "https:" && rules.some((rule) => rule(url))) return;
    if (refuse(reason, url)) throw new GuardError("outbound", `${reason}: ${url.hostname}`);
  };

  return async (input, init) => {
    const original = new Request(input, init);
    const follow = original.redirect;
    let request = new Request(original, { redirect: "manual" });
    for (let hop = 0; ; hop++) {
      const url = new URL(request.url);
      check(url);
      const { method, headers: sent, signal } = request;
      const hadBody = request.body !== null;
      const response = await send(request);
      const location = response.headers.get("Location");
      if (![301, 302, 303, 307, 308].includes(response.status) || !location || follow === "manual") return response;
      if (follow === "error") throw new TypeError("Unexpected redirect");
      const toGet = response.status === 303 ? method !== "HEAD" : response.status < 303 && method === "POST";
      // The body was already streamed, so the caller has to decide whether to send it again.
      if (hadBody && !toGet) return response;
      if (hop >= MAX_REDIRECTS) throw new TypeError("Too many redirects");
      await response.body?.cancel();
      const next = new URL(location, url);
      const headers = new Headers(sent);
      if (toGet) for (const name of ["Content-Type", "Content-Length", "Content-Encoding", "Content-Language", "Content-Location"]) headers.delete(name);
      // Custom headers often carry API keys, so another origin gets only harmless ones.
      if (next.origin !== url.origin) {
        for (const name of [...headers.keys()]) if (!["accept", "accept-language", "user-agent"].includes(name)) headers.delete(name);
      }
      request = new Request(next, { method: toGet ? "GET" : method, headers, redirect: "manual", signal });
    }
  };
}
