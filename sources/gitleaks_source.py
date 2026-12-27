#!/usr/bin/env python3
"""Turn a Gitleaks JSON report into atrwall findings. The secret itself is never read or sent."""
import argparse
import json
import re

from atrwall_client import base_url, fingerprint, send_scan, text

# Gitleaks has no severity. This rule guesses from randomness, so it is wrong more often.
LESS_CERTAIN = {"generic-api-key"}


def normalize(report):
    findings = {}
    for item in report:
        commit, path, rule = item.get("Commit") or "", item["File"], item["RuleID"]
        line = item.get("StartLine") or 0
        key = fingerprint(commit, path, rule, str(line))
        link = item.get("Link") or ""
        findings[key] = {
            "fingerprint": key,
            "check_id": text(rule, 200),
            "title": text(item.get("Description") or rule, 500),
            "severity": "medium" if rule in LESS_CERTAIN else "high",
            "resource_uid": text(f"{path}:{line}", 1000),
            "resource_type": "file",
            "detail": f"Found in {text(path, 1000)}, line {line}" + (f", commit {commit[:12]}" if commit else ""),
            "remediation": "Revoke or replace the secret first. Deleting it from the file does not help, because it stays in Git history.",
            "categories": ["secrets"],
            "url": link if link.startswith("https://") and len(link) <= 1000 else "",
        }
    return list(findings.values())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report")
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--dry-run", action="store_true", help="print counts, send nothing")
    args = parser.parse_args()
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo):
        raise SystemExit("--repo must look like owner/name")
    with open(args.report, encoding="utf-8") as handle:
        findings = normalize(json.load(handle))
    if args.dry_run:
        print(f"github: {len(findings)} failed")
        return
    send_scan(base_url(), {"tool": "gitleaks", "provider": "github", "account": args.repo}, findings)


if __name__ == "__main__":
    main()
