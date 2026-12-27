# atrwall

Collects security findings from open-source scanners in one place, so a dashboard can read them.

```
Prowler (AWS, Google Cloud, Cloudflare) ─┐
Gitleaks (Git history)                  ─┼─► Worker ─► D1 ─► your dashboard
your own source                         ─┘
```

Scanners run in GitHub Actions with read-only access. To connect another one, see [SOURCES.md](SOURCES.md).

Three parts protect instead of report:

- [`@atrwall/guard`](packages/guard): a library that protects your apps from the inside
- [`atrwall-edge`](edge): Cloudflare firewall rules, rate limits and admin login, managed from one file
- [`atrwall-server`](server): firewall, SSH and cloud credential protection for AWS and Google Cloud servers

## Finding statuses

| Status | Meaning |
|---|---|
| `open` | The check failed in the last scan |
| `muted` | Failed, but muted in the scanner |
| `fixed` | The same check now **passes** on the same resource |
| `stale` | Not reported last time: the resource is gone, or the tool could not read it |

`stale` is separate from `fixed` so that a lost permission never looks like a repair.

## Setup

### 1. Cloudflare

1. Create a D1 database named `atrwall` and copy its ID.
2. Create an API token that can edit Workers Scripts and D1.
3. In GitHub, under **Settings > Secrets and variables > Actions**, add:
   - Secrets: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`
   - Variable: `D1_DATABASE_ID`
4. Run the **Deploy** workflow.
5. In the Worker's settings, add a secret named `READ_TOKEN` with a long random value.
6. Add the GitHub variable `ATRWALL_URL`, such as `https://atrwall.<subdomain>.workers.dev`.

### 2. AWS

1. In IAM, add an OpenID Connect provider: URL `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`.
2. Create a role with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`, and this trust policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": { "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:pqbgiang@OWNER_ID/atrwall@REPO_ID:ref:refs/heads/main"
    } }
  }]
}
```

`OWNER_ID` is `id` at `https://api.github.com/users/pqbgiang`. For the exact `sub` prefix, run `gh api repos/pqbgiang/atrwall/actions/oidc/customization/sub`. Repositories created before 15 July 2026 use the older form without IDs.

3. Add the secret `AWS_ROLE_ARN` and the variable `AWS_ENABLED` = `true`. `AWS_REGION` is optional and defaults to `ap-southeast-1`. All enabled regions are scanned either way.

A scan must finish within the role's one-hour session. For a longer one, raise the role's maximum session and `role-duration-seconds`.

### 3. Google Cloud

1. Create a service account with the roles `Viewer` and `Service Usage Consumer`.
2. Create a Workload Identity Federation provider for GitHub, with this attribute condition:
   `assertion.repository_id == 'REPO_ID' && assertion.ref == 'refs/heads/main'`
3. Let that identity impersonate the service account (`Workload Identity User`).
4. Add the secrets `GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_SERVICE_ACCOUNT` and `GCP_PROJECT_ID`, and the variable `GCP_ENABLED` = `true`.

### 4. Cloudflare posture

Finds Workers open on `workers.dev`, public preview URLs and R2 buckets, plain-text secrets, and weak WAF, rate limit, TLS and DNS settings.

1. Create a **second** API token with read permissions only. Don't reuse the deploy token. Start with Account Settings, Workers Scripts, Workers R2 Storage, Zone, Zone Settings, DNS, Firewall Services and Zone WAF.
2. Add it as the secret `CLOUDFLARE_SCAN_TOKEN`, and set the variable `CLOUDFLARE_ENABLED` = `true`. It also uses `CLOUDFLARE_ACCOUNT_ID` from step 1.

Unlike AWS and Google Cloud, this needs a stored token, so give it an expiry date. A missing permission appears in the log as "not verified".

`atrwall` itself will be reported while it runs on `workers.dev`. That finding is correct.

Then run the **Prowler scan** workflow. It also runs every night at 02:17 Vietnam time.

### 5. Leaked secrets

Gitleaks scans each repository's full Git history, so it also finds secrets that were deleted later. Only the location is sent, never the secret.

1. Set the variable `GITLEAKS_ENABLED` = `true`. By default it scans this repository only.
2. To scan others, add two secrets:
   - `SCAN_REPOS`: one `owner/name` per line. It is a secret because the names of private repositories are private.
   - `SCAN_GITHUB_TOKEN`: a fine-grained token with an expiry date and read-only **Contents** access to those repositories.
3. Run the **Gitleaks scan** workflow. It also runs every night at 02:47 Vietnam time.

When it finds a real secret, **revoke it first**. Afterwards, or for a false alarm, add its fingerprint to `.gitleaksignore` in that repository. The finding then becomes `stale`, not `fixed`, because no scanner can prove that a secret was revoked.

## Reading results

Send `Authorization: Bearer <READ_TOKEN>` from your server, never from a browser.

- `GET /v1/summary`: counts by tool, account, status and severity, plus recent scans
- `GET /v1/findings?status=open&severity=high&provider=aws&limit=50&offset=0`
  - `tool=gitleaks`: only findings from that tool
  - `category=internet-exposed`: only findings in that Prowler category
  - `since=2026-12-27`: only findings first seen from that date

For a "fix first" list, start with `severity=critical`, then `severity=high&category=internet-exposed`.

## Guard events

Apps that use [`@atrwall/guard`](packages/guard) can send their events here.

1. Add a Worker secret named `EVENT_TOKENS`: a JSON object with one random token of 32 or more characters per app, such as `{"shop":"..."}`. Create one with `openssl rand -hex 32`.
2. Give each app its own token. It can only add events for that app, and cannot read anything.

Read them with the `READ_TOKEN`:

- `GET /v1/events/summary?hours=24`: totals by app, rule and action
- `GET /v1/events?hours=24&app=shop&rule=access&action=block&limit=50&offset=0`

Events are grouped by hour and contain IP addresses and user IDs. They are deleted after 30 days, which `EVENT_RETENTION_DAYS` in `wrangler.jsonc` changes. Each app keeps full details for about 2,000 different events an hour. After that, only the counts are kept.

## Security

- Imports need a token signed by GitHub for the exact workflow and branch in `ALLOWED_WORKFLOWS`. There is no import password to leak.
- Raw resource data stays in the runner. Findings are never written to logs or artifacts.
- Prowler, its dependencies and Gitleaks are pinned by hash, and Actions by commit.
- Protect the `main` branch: anyone who can push to it can use the cloud roles.
- Before production, move from `workers.dev` to a custom domain (see `wrangler.jsonc`).

## Development

```sh
npm ci
npm run typecheck && npm test
python3 sources/prowler_source.py --dry-run path/to/report.ocsf.json
```

To update Prowler, edit `sources/requirements.in`, then run:

```sh
uv pip compile --python-version 3.12 --python-platform linux --generate-hashes sources/requirements.in -o sources/requirements.txt
```

## License

Apache 2.0. Prowler is a separate project under its own Apache 2.0 license.
