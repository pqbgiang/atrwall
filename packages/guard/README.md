# @atrwall/guard

Protection that runs inside your app, where the user, tenant and AI tool are known.

```
Request ─► Cloudflare / AWS WAF / Cloud Armor ─► guard ─► your app ─► guard.fetch ─► allowed hosts
```

| Rule | What it stops |
|---|---|
| `limits` | Too many requests per address, user or tenant |
| `access` | Signed-out users, missing roles, reading another tenant's data |
| `canary` | Scanners that request paths no real user knows |
| `maxBodyBytes` | Oversized uploads, also without `Content-Length` |
| `tools` | AI agents calling tools they should not, or risky ones without approval |
| `outbound` | Data sent to unknown hosts, including through redirects |

It has no dependencies and works anywhere with web-standard `Request` and `Response`: Cloudflare Workers, Hono, Next.js, and Node 20 or later.

**It does not** absorb large DDoS attacks, protect SSH, or detect prompt injection. Use your cloud's edge protection and private access for the first two. For the third, assume an agent can be tricked, and use `tools` to limit what it can do.

## Start in log mode

Every rule only reports until you turn it on, so **log mode protects nothing**. Keep your existing checks in place, watch the events, then switch rules on one at a time:

```ts
mode: "log",
modes: { outbound: "block", tool: "block" },
```

[ROLLOUT.md](ROLLOUT.md) is a step-by-step plan for an existing app.

## Cloudflare Workers

```ts
import { cloudflareIp, createGuard } from "@atrwall/guard";
import { DurableObjectStore, GuardCounter } from "@atrwall/guard/cloudflare";

export { GuardCounter };

interface Env {
  GUARD: DurableObjectNamespace;
}

export default {
  fetch(request, env, ctx) {
    const guard = createGuard({
      mode: "log",
      clientIp: cloudflareIp,
      store: new DurableObjectStore(env.GUARD),
      identify: async (request) => verifySession(request), // yours: { user, tenant, roles } or null
      maxBodyBytes: 1_000_000,
      limits: [
        { name: "login", match: "/login", methods: ["POST"], by: "ip", max: 10, windowSeconds: 60, onStoreError: "closed" },
        { name: "api", match: "/api/*", by: "user", max: 300, windowSeconds: 60 },
      ],
      access: [{ match: "/admin/*", roles: ["owner"] }],
      outbound: { allow: ["api.github.com", "*.googleapis.com"] },
      onEvent: (event) => console.log(JSON.stringify(event)),
    });
    return guard.wrap(async (request) => {
      const reply = await guard.fetch("https://api.github.com/zen");
      return new Response(reply.body);
    })(request, env, ctx);
  },
} satisfies ExportedHandler<Env>;
```

```jsonc
// wrangler.jsonc
"durable_objects": { "bindings": [{ "name": "GUARD", "class_name": "GuardCounter" }] },
"migrations": [{ "tag": "guard-v1", "new_sqlite_classes": ["GuardCounter"] }]
```

Each matching limit costs one Durable Object request, so limit the paths that matter instead of `*`. A canary ban adds one to every request.

## AWS and Google Cloud

Create the guard once at startup, and tell it how many proxies add to `X-Forwarded-For`:

```ts
clientIp: forwardedIp(1), // AWS load balancer. Use 2 for a Google Cloud external Application Load Balancer.
store: new MemoryStore(),
```

`MemoryStore` counts per process. With several servers, share the counts through Redis, using the client you already have:

```ts
store: new RedisStore((script, key, args) => redis.eval(script, 1, key, ...args)), // ioredis
store: new RedisStore((script, key, args) => redis.eval(script, { keys: [key], arguments: args })), // node-redis
```

If Redis does not answer within 500 ms, it counts as down. Accept traffic only from the load balancer, or callers can forge their address.

## Next.js

```ts
// middleware.ts, or proxy.ts in newer versions
export default guardMiddleware(guard); // from "@atrwall/guard/next"
```

Middleware sees only `Content-Length`. Wrap upload route handlers with `guard.wrap` too, and check permissions again where data is read.

## AI tools

```ts
tools: {
  agents: { support: { allow: ["search_docs"], needsApproval: ["refund"] } },
  approve: async (call) => askAPerson(call), // only true counts as yes
  maxCallsPerMinute: 30,
},

await guard.tool({ agent: "support", tool: "refund", args, identity }, (args) => refund(args));
```

Set `agent` in your own code, never from the model's output. Use the `args` passed to your function, because those are the ones that were approved. A refused call throws `GuardError`.

## Send events to atrwall

```ts
// Outside the handler, so equal events can be grouped
const onEvent = createReporter({ url: "https://atrwall.example.com", token: EVENT_TOKEN });
```

Equal events are grouped for 5 seconds and sent once with a count, so an attack costs a few requests. If atrwall is down, events are dropped and your app carries on. On Workers, events from `guard.fetch` and `guard.tool` can be lost when no request rule has reported at about the same time, because nothing keeps the Worker alive to send them.

On Workers, secrets are available at the top level through `import { env } from "cloudflare:workers"`.

## Good to know

- **Paths:** matching ignores case, extra slashes and encoding. A disguised path, such as one with an encoded `..`, matches every path rule.
- **Store failure:** limits allow requests unless `onStoreError` is `"closed"`. `maxCallsPerMinute` always refuses.
- **Outbound:** only calls made through `guard.fetch` are checked. It checks host names, not the addresses they resolve to, so list only hosts you trust. It returns a redirect unfollowed if that would resend a request body.
- **Events:** contain the address, user, tenant and path, but no query strings, headers, bodies or tool arguments. Keep secrets out of paths.
- **Canary paths:** keep them in private config. If they are in a public repo, attackers can avoid them.
