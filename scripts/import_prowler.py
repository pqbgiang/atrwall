#!/usr/bin/env python3
"""Trim a Prowler JSON-OCSF report and send it to the atrwall Worker.

Standard library only. Logs counts, never findings, because Actions logs
become public if the repository does.
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

AUDIENCE = "atrwall"
FINDINGS_PER_BATCH = 200
PASSED_PER_BATCH = 5000
SEVERITIES = {"critical", "high", "medium", "low", "informational"}


def text(value, limit):
    return str(value or "")[:limit]


def fingerprint(*parts):
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]


def normalize(report):
    """Return {(provider, account): {"findings": [...], "passed": [...], "unverified": n}}."""
    groups = {}
    for item in report:
        status = item.get("status_code")
        cloud = item.get("cloud") or {}
        extra = item.get("unmapped") or {}
        provider = extra.get("provider") or cloud.get("provider") or ""
        account = (cloud.get("account") or {}).get("uid") or extra.get("provider_uid") or ""
        if not provider or not account:
            raise ValueError("report has a finding with no provider or account")
        group = groups.setdefault((provider, account), {"findings": {}, "passed": set(), "unverified": 0})
        if status not in ("PASS", "FAIL"):
            # MANUAL proves neither a problem nor a fix, often because of a missing permission.
            group["unverified"] += 1
            continue
        resource = (item.get("resources") or [{}])[0]
        check = item["metadata"]["event_code"]
        region = resource.get("region") or cloud.get("region") or ""
        resource_uid = resource.get("uid") or resource.get("name") or ""
        key = fingerprint(provider, account, check, region, resource_uid)
        if status == "PASS":
            group["passed"].add(key)
            continue
        severity = str(item.get("severity") or "").lower()
        finding = {
            "fingerprint": key,
            "check_id": text(check, 200),
            "title": text(item["finding_info"].get("title"), 500),
            "severity": severity if severity in SEVERITIES else "informational",
            "service": text((resource.get("group") or {}).get("name"), 100),
            "region": text(region, 100),
            "resource_uid": text(resource_uid, 1000),
            "resource_type": text(resource.get("type"), 200),
            "detail": text(item.get("status_detail"), 2000),
            "remediation": text((item.get("remediation") or {}).get("desc"), 2000),
            "categories": [text(c, 100) for c in (extra.get("categories") or [])[:20]],
            "muted": item.get("status") == "Suppressed",
        }
        previous = group["findings"].get(key)
        # Same check on the same resource twice: an unmuted failure wins.
        if previous is None or (previous["muted"] and not finding["muted"]):
            group["findings"][key] = finding
    return {
        k: {
            "findings": list(g["findings"].values()),
            "passed": sorted(g["passed"] - g["findings"].keys()),
            "unverified": g["unverified"],
        }
        for k, g in groups.items()
    }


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


def send(base, groups, get_token):
    for (provider, account), group in groups.items():
        if not group["findings"] and not group["passed"]:
            print(f"::warning::{provider}: one account returned only unverified checks, skipped")
            continue
        scope = {"provider": provider, "account": account}
        for batch in chunks(group["findings"], FINDINGS_PER_BATCH):
            post(base, "/v1/scans/batch", {**scope, "findings": batch, "passed": []}, get_token)
        for batch in chunks(group["passed"], PASSED_PER_BATCH):
            post(base, "/v1/scans/batch", {**scope, "findings": [], "passed": batch}, get_token)
        result = post(base, "/v1/scans/complete", {**scope, "expected": len(group["findings"])}, get_token)
        print(f"{provider}: sent {len(group['findings'])} failed, {len(group['passed'])} passed, "
              f"{group['unverified']} not verified, {result['stale']} now stale")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--dry-run", action="store_true", help="print counts, send nothing")
    args = parser.parse_args()
    with open(args.report, encoding="utf-8") as handle:
        groups = normalize(json.load(handle))
    if not any(g["findings"] or g["passed"] for g in groups.values()):
        raise SystemExit("Prowler returned no results. Check the cloud permissions.")
    if args.dry_run:
        for (provider, _), group in groups.items():
            print(f"{provider}: {len(group['findings'])} failed, {len(group['passed'])} passed, {group['unverified']} not verified")
        return
    base = os.environ.get("ATRWALL_URL", "").rstrip("/")
    if not base.startswith("https://"):
        raise SystemExit("ATRWALL_URL must be an https:// address")
    send(base, groups, github_token)


if __name__ == "__main__":
    sys.exit(main())
