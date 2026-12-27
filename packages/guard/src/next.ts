import type { Guard } from "./index.js";
import type { Context } from "./types.js";

/**
 * For Next.js middleware.ts or proxy.ts. Returning nothing lets the request continue.
 * It checks Content-Length only, so also use guard.wrap in route handlers that accept uploads.
 */
export function guardMiddleware(guard: Guard): (request: Request, context?: Context) => Promise<Response | undefined> {
  return async (request, context) => (await guard.check(request, context)).response;
}
