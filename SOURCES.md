# Writing a source

A source runs a tool and sends what it found. It can be written in any language, because the contract is JSON over HTTPS. The format is `atrwall/0`: it can still change until a few more sources have used it.

```
tool ─► your source ─► POST /v1/scans/batch (repeat) ─► POST /v1/scans/complete
```

Read `sources/gitleaks_source.py` first. It is the smallest real example.

## In Python

```python
from atrwall_client import base_url, fingerprint, send_scan

findings = [{
    "fingerprint": fingerprint("server-1", "open-port", "22"),
    "check_id": "open-port",
    "title": "SSH is open to the internet",
    "severity": "high",
    "resource_uid": "server-1:22",
}]
send_scan(base_url(), {"tool": "my-scanner", "provider": "aws", "account": "123456789012"}, findings)
```

## In any language

1. Get a GitHub Actions OIDC token with the audience `atrwall`, and send it as `Authorization: Bearer <token>`. It lasts only a few minutes, so get a new one for each request.
2. Send one or more batches that follow [`schema/scan-batch.schema.json`](schema/scan-batch.schema.json). Send one empty batch if nothing was found.
3. Send `{"format", "tool", "provider", "account", "expected"}` to `/v1/scans/complete`, where `expected` is the number of different findings. If the count differs, the scan is refused and nothing changes status.

Then add the workflow to `ALLOWED_WORKFLOWS` in `wrangler.jsonc`, as `owner/repo/.github/workflows/file.yml@refs/heads/main`.

## Rules

- **Fingerprints are stable.** The same problem gets the same one in every scan. Leave out dates, scores and anything else that changes.
- **`passed` means proven.** List a fingerprint there only if the check ran and passed. This is the only way to mark a finding `fixed`. Anything not mentioned becomes `stale`.
- **Never send an unfinished scan.** If the tool failed, exit with an error instead.
- **Never send secrets.** Say where a secret is, not what it is.
- **Never log findings.** Print counts only.
- **One scan covers one tool, provider and account.** Filtered scans make everything they skipped `stale`.
