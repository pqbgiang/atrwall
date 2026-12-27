# atrwall-edge

Manages Cloudflare protection for a domain from one JSON file, so every change is reviewed, repeatable and easy to undo.

```
edge.json (private repo) ─► pull request: plan ─► merge: apply ─► Cloudflare
                                                                     │
                            nightly: report manual changes ◄─────────┘
```

| Setting | What it does |
|---|---|
| `settings` | `ssl`, `always_use_https`, `automatic_https_rewrites`, `min_tls_version`, `tls_1_3` |
| `block_paths` | Blocks paths that only scanners ask for |
| `rate_limits` | Limits requests per IP address to the listed paths |
| `admin` | Asks for a login (Cloudflare Access) before the page loads, for the people you list |
| `close_workers_dev` | Turns off `workers.dev` and preview addresses, which skip all the rules above |
| `managed_rules` | Turns on the Cloudflare Managed Ruleset. Paid plans only |
| `rules` | Your own firewall expressions, with `block` or `managed_challenge` |
| `check_urls` | Addresses that must keep working when `settings` change |

DDoS protection is always on for domains proxied through Cloudflare, so there is nothing to manage. All of this needs a domain on Cloudflare: it does not apply to `workers.dev` addresses.

## Set up

**1. Create an API token** in Cloudflare, limited to the one account and domain, with an expiry date:

- Zone: Zone Read, Zone Settings Edit, Zone WAF Edit, Workers Routes Read
- Account: Access: Apps and Policies Edit, Workers Scripts Edit

**2. In a private repository**, add the token as the secret `CLOUDFLARE_EDGE_TOKEN`, copy `edge.example.json` to `edge.json`, and edit it. Keep it private, because it names your admin pages and limits.

**3. Add `.github/workflows/edge.yml`**, with the commit of this repository that you reviewed:

```yaml
name: Cloudflare edge
on:
  pull_request:
    paths: [edge.json]
  push:
    branches: [main]
    paths: [edge.json]
  schedule:
    - cron: "17 20 * * *"
  workflow_dispatch:
permissions:
  contents: read
concurrency: edge
jobs:
  edge:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: pqbgiang/atrwall/edge@COMMIT_SHA
        with:
          command: ${{ github.event_name == 'push' && 'apply' || github.event_name == 'schedule' && 'drift' || 'plan' }}
          token: ${{ secrets.CLOUDFLARE_EDGE_TOKEN }}
```

Or run it yourself:

```sh
export CLOUDFLARE_API_TOKEN=...
./edge/atrwall-edge plan edge.json
./edge/atrwall-edge apply edge.json
```

## How it stays safe

- It changes only rules and logins it made itself, plus the settings and Workers you list. Rules you made in the dashboard stay.
- It checks your plan's limits before the first change.
- It refuses to close `workers.dev` for a Worker that has no other address.
- When settings change, it checks `check_urls` and puts the settings back if one stops working. `ssl` requires at least one address.
- It refuses to remove a login unless you run it yourself with `--allow-public`.

To undo rules, remove them from the file and apply. Removing something from `settings` or `close_workers_dev` leaves it as it is, so set the old value instead.

## Good to know

- **Free plan:** 5 firewall rules, and 1 rate limit with a 10-second window. Put login and other sensitive paths in that one limit, and use [`@atrwall/guard`](../packages/guard) for limits per user.
- **`admin` blocks programs too.** Do not put an API that other systems call behind it, such as the atrwall Worker's own address.
- **`close_workers_dev` lasts until the next deploy.** Also set `"workers_dev": false` and `"preview_urls": false` in the Worker's `wrangler.jsonc`.
- **Do not list the guard's canary paths in `block_paths`.** The guard would never see them.
- **Servers on AWS or Google Cloud** can be reached around Cloudflare by their own address. Use Cloudflare Tunnel, or [`atrwall-server`](../server) to accept only Cloudflare's addresses.
