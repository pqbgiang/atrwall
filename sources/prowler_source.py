#!/usr/bin/env python3
"""Turn a Prowler JSON-OCSF report into atrwall findings."""
import argparse
import json

from atrwall_client import base_url, fingerprint, send_scan, text

SEVERITIES = {"critical", "high", "medium", "low", "informational"}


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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--dry-run", action="store_true", help="print counts, send nothing")
    args = parser.parse_args()
    with open(args.report, encoding="utf-8") as handle:
        groups = normalize(json.load(handle))
    # Prowler always reports passes, so no results at all means it could not read the account.
    if not any(g["findings"] or g["passed"] for g in groups.values()):
        raise SystemExit("Prowler returned no results. Check the cloud permissions.")
    for (provider, account), group in groups.items():
        if args.dry_run:
            print(f"{provider}: {len(group['findings'])} failed, {len(group['passed'])} passed, {group['unverified']} not verified")
        elif not group["findings"] and not group["passed"]:
            print(f"::warning::{provider}: one account returned only unverified checks, skipped")
        else:
            send_scan(base_url(), {"tool": "prowler", "provider": provider, "account": account}, **group)


if __name__ == "__main__":
    main()
