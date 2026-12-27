# Adding the guard to an existing app

A plan for going from no guard to blocking without surprising users. Allow about two weeks. Keep the app's current login and permission checks the whole time, because the guard is a second layer.

Keep the finished config in the app's own **private** repository. Limits, roles, internal hosts and canary paths help an attacker.

## 1. Prepare

- [ ] List the public routes: login, sign-up, uploads, webhooks, admin, API.
- [ ] Find where the app verifies a session. `identify` should call that same code, not a copy.
- [ ] Decide how a request names its tenant (path, subdomain or header), if the app has tenants.
- [ ] List every host the server calls: APIs, storage, email, AI providers.
- [ ] List each AI agent and its tools. Mark the ones that spend money, delete, send or change permissions.
- [ ] Choose a store: `DurableObjectStore` on Workers, `RedisStore` for several servers, `MemoryStore` for one server.
- [ ] Check `clientIp` with a real request. Send a fake `X-Forwarded-For` and confirm the guard ignores it.

## 2. Install in log mode

Until the package is on npm, build a file and commit it to the app:

```sh
npm ci && npm pack -w packages/guard       # in atrwall
npm install ./vendor/atrwall-guard-0.1.0.tgz   # in the app
```

- [ ] Set `mode: "log"` and wrap the app's handler.
- [ ] Add an app token to atrwall's `EVENT_TOKENS`, and use `createReporter` as `onEvent`.
- [ ] Replace `fetch` with `guard.fetch` for calls to other services.
- [ ] Run agent tool calls through `guard.tool`.
- [ ] Deploy to staging. Confirm that the app behaves as before and that events arrive.

## 3. Watch for a week

Look at `GET /v1/events/summary?hours=168`, then `GET /v1/events?rule=<rule>`.

| Event | Usually means |
|---|---|
| `access` for a signed-in user | A role or tenant rule is wrong, or the app has a real permission gap |
| `rateLimit` for normal users | The limit is too low, or an office shares one address |
| `outbound` | A host is missing from the list, or something unexpected is calling out |
| `tool` | A tool is missing from the list, or the agent is trying something it should not |
| `request`, `canary` | Mostly scanners |

## 4. Turn on blocking, one rule at a time

Use `modes`, wait a day or two after each, and go from least to most likely to affect users:

1. `canary`, without `banSeconds`
2. `request` and `bodySize`
3. `outbound`
4. `tool`
5. `rateLimit`
6. `access`

Move on when the rule has reported nothing unexplained for two days. To undo a step, set the rule back to `"log"` and deploy.

## 5. Test it

On staging only:

- [ ] Request `/admin` signed out, with the wrong role, and as `/ADMIN`, `//admin` and `/%61dmin`.
- [ ] Ask for another tenant's data.
- [ ] Send more login attempts than the limit allows.
- [ ] Stop the store. Login should be refused, and normal pages should still work.
- [ ] Put an instruction to call a forbidden tool into text the agent reads.
- [ ] Make the server fetch a host that is not listed.

Done when every rule blocks, each test gives the expected result, and someone looks at the events weekly.
