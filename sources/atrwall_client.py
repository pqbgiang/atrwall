"""Send findings to atrwall in the format described in SOURCES.md.

Standard library only. Prints counts, never findings, because Actions logs
become public if the repository does.
"""
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

FORMAT = "atrwall/0"
AUDIENCE = "atrwall"
FINDINGS_PER_BATCH = 200
PASSED_PER_BATCH = 5000


def text(value, limit):
    return str(value or "")[:limit]


def fingerprint(*parts):
    """Stable ID: the same problem must get the same ID in every scan."""
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def chunks(items, size):
    return [items[i : i + size] for i in range(0, len(items), size)]


def github_token():
    """Short-lived identity token, so there is no import secret to leak."""
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + urllib.parse.quote(AUDIENCE)
    request = urllib.request.Request(
        url, headers={"Authorization": "Bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)["value"]


def post(base, path, body, get_token):
    data = json.dumps(body).encode()
    for attempt in range(4):
        try:
            request = urllib.request.Request(
                base + path,
                data=data,
                headers={
                    "Authorization": "Bearer " + get_token(),
                    "Content-Type": "application/json",
                    "User-Agent": "atrwall-importer",
                },
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code != 429:
                raise SystemExit(f"{path} refused: HTTP {error.code} {error.read(300).decode(errors='replace')}")
            reason = f"HTTP {error.code}"
        except (urllib.error.URLError, TimeoutError) as error:
            reason = type(error).__name__
        if attempt < 3:
            time.sleep(2**attempt)
    raise SystemExit(f"{path} failed after 4 attempts: {reason}")


def send_scan(base, scope, findings, passed=(), unverified=0, get_token=github_token):
    """Send one complete scan. scope is {"tool", "provider", "account"}.

    An empty scan is valid and means "nothing found", so call this only when the tool really ran.
    """
    scope = {"format": FORMAT, **scope}
    batches = [(batch, []) for batch in chunks(findings, FINDINGS_PER_BATCH)]
    batches += [([], batch) for batch in chunks(passed, PASSED_PER_BATCH)]
    for some_findings, some_passed in batches or [([], [])]:
        post(base, "/v1/scans/batch", {**scope, "findings": some_findings, "passed": some_passed}, get_token)
    result = post(base, "/v1/scans/complete", {**scope, "expected": len(findings)}, get_token)
    print(
        f"{scope['tool']}/{scope['provider']}: sent {len(findings)} failed, {len(passed)} passed, "
        f"{unverified} not verified, {result['stale']} now stale"
    )


def base_url():
    base = os.environ.get("ATRWALL_URL", "").rstrip("/")
    if not base.startswith("https://"):
        raise SystemExit("ATRWALL_URL must be an https:// address")
    return base
