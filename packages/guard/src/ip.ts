/** For apps reached only through Cloudflare. If the origin is reachable directly, this header can be forged. */
export function cloudflareIp(request: Request): string | null {
  return request.headers.get("CF-Connecting-IP");
}

/**
 * Reads X-Forwarded-For from the right, because callers can forge the left side.
 * fromRight is 1 for an AWS load balancer, and 2 for a Google Cloud external Application Load Balancer.
 */
export function forwardedIp(fromRight: number): (request: Request) => string | null {
  if (!Number.isInteger(fromRight) || fromRight < 1) throw new TypeError("fromRight must be 1 or more");
  return (request) => {
    const parts = (request.headers.get("X-Forwarded-For") ?? "").split(",").map((s) => s.trim());
    return parts.at(-fromRight) || null;
  };
}

/** One IPv6 customer usually controls a whole /64, so count that as one address. */
export function ipKey(ip: string | null): string {
  if (!ip) return "unknown";
  const address = ip.toLowerCase().split("%")[0]!;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(address);
  if (mapped) return mapped[1]!;
  if (!address.includes(":")) return address;
  const [head = "", tail] = address.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const groups = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return `${groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, "")).join(":")}::/64`;
}
