import type { Match } from "./types.js";

/**
 * One spelling per path, so "/%61dmin", "//admin/" and "/ADMIN" all compare as "/admin".
 * It is deliberately broad: matching too much is safer than a bypass.
 * Returns null for paths that routers read differently, such as an encoded "..".
 */
export function normalizePath(pathname: string): string | null {
  let path = pathname;
  for (let i = 0; ; i++) {
    let decoded: string;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      // "/100%25" decodes once to "/100%", which is a normal path. A bad first pass is not.
      if (i === 0) return null;
      break;
    }
    if (decoded === path) break;
    if (i === 3) return null;
    path = decoded;
  }
  if (/[\u0000-\u001f\u007f]/.test(path)) return null;
  const parts: string[] = [];
  for (const part of path.replaceAll("\\", "/").split("/")) {
    if (part === "" || part === ".") continue;
    // URL already resolved plain "..", so one that is left was hidden by encoding.
    if (part === "..") return null;
    parts.push(part);
  }
  return `/${parts.join("/")}`.toLowerCase();
}

function matchesPattern(pattern: string, path: string): boolean {
  if (pattern === "*" || pattern === "/*") return true;
  const wildcard = pattern.endsWith("/*");
  const base = normalizePath(wildcard ? pattern.slice(0, -2) : pattern);
  return path === base || (wildcard && path.startsWith(`${base}/`));
}

/** A path that could not be normalized matches every pattern, so it cannot slip past a rule. */
export function matches(match: Match, request: Request, path: string | null): boolean {
  if (typeof match === "function") return match(request);
  if (path === null) return true;
  return (typeof match === "string" ? [match] : match).some((pattern) => matchesPattern(pattern, path));
}

export function validatePatterns(match: Match): void {
  if (typeof match === "function") return;
  for (const pattern of typeof match === "string" ? [match] : match) {
    const star = pattern.indexOf("*");
    const ok = pattern === "*" || (pattern.startsWith("/") && (star === -1 || (star === pattern.length - 1 && pattern.endsWith("/*"))));
    if (!ok) throw new TypeError(`Invalid path pattern "${pattern}". Use "/path" or "/path/*".`);
  }
}
