import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "sources"))
import atrwall_client  # noqa: E402
import gitleaks_source  # noqa: E402
from prowler_source import normalize  # noqa: E402

FAIL = {
    "status_code": "FAIL", "status": "New", "status_detail": "Port 22 is open", "severity": "High",
    "metadata": {"event_code": "ssh_open"}, "finding_info": {"title": "SSH closed"},
    "remediation": {"desc": "Close it"}, "unmapped": {"provider": "aws", "categories": ["internet-exposed"]},
    "cloud": {"account": {"uid": "1"}, "region": "us-east-1"},
    "resources": [{"uid": "sg-1", "region": "us-east-1", "type": "SG", "group": {"name": "ec2"},
                   "data": {"metadata": {"private": "do-not-send"}}}],
}


def variant(**changes):
    return {**copy.deepcopy(FAIL), **changes}


class NormalizeTest(unittest.TestCase):
    def group(self, report):
        return normalize(report)[("aws", "1")]

    def test_keeps_fields_and_drops_raw_resource_data(self):
        group = self.group([FAIL])
        self.assertEqual(group["findings"][0]["severity"], "high")
        self.assertNotIn("do-not-send", str(group))

    def test_pass_has_the_same_fingerprint_as_its_failure(self):
        failed = self.group([FAIL])["findings"][0]["fingerprint"]
        self.assertEqual(self.group([variant(status_code="PASS")])["passed"], [failed])

    def test_failure_beats_pass_on_the_same_resource(self):
        group = self.group([FAIL, variant(status_code="PASS")])
        self.assertEqual((len(group["findings"]), group["passed"]), (1, []))

    def test_unmuted_failure_beats_muted(self):
        group = self.group([variant(status="Suppressed"), FAIL])
        self.assertFalse(group["findings"][0]["muted"])

    def test_manual_is_counted_but_never_a_result(self):
        self.assertEqual(
            self.group([variant(status_code="MANUAL")]), {"findings": [], "passed": [], "unverified": 1}
        )


LEAK = {
    "RuleID": "aws-access-token", "Description": "AWS key", "StartLine": 3, "File": "a.py", "Commit": "c" * 40,
    "Match": "do-not-send", "Secret": "do-not-send", "Author": "do-not-send", "Email": "do-not-send", "Message": "do-not-send",
    "Link": "https://github.com/me/demo/blob/x/a.py#L3",
}


class GitleaksTest(unittest.TestCase):
    def test_never_includes_the_secret_or_the_author(self):
        findings = gitleaks_source.normalize([LEAK])
        self.assertEqual((findings[0]["severity"], findings[0]["resource_uid"]), ("high", "a.py:3"))
        self.assertNotIn("do-not-send", str(findings))

    def test_same_leak_keeps_its_fingerprint_and_other_leaks_differ(self):
        first, again, other = [gitleaks_source.normalize([{**LEAK, **c}])[0]["fingerprint"] for c in ({}, {"Entropy": 1}, {"StartLine": 4})]
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)


class ClientTest(unittest.TestCase):
    SCOPE = {"tool": "t", "provider": "p", "account": "a"}

    def sent(self, findings, passed=()):
        calls = []
        original = atrwall_client.post
        atrwall_client.post = lambda base, path, body, token: calls.append((path, body)) or {"stale": 0}
        try:
            atrwall_client.send_scan("https://x", self.SCOPE, findings, passed)
        finally:
            atrwall_client.post = original
        return calls

    def test_a_clean_scan_is_still_reported(self):
        self.assertEqual([path for path, _ in self.sent([])], ["/v1/scans/batch", "/v1/scans/complete"])

    def test_large_scans_are_split(self):
        calls = self.sent([{}] * 450, ["f"] * 5001)
        self.assertEqual([len(b.get("findings", [])) for _, b in calls], [200, 200, 50, 0, 0, 0])
        self.assertEqual(calls[-1][1]["expected"], 450)


if __name__ == "__main__":
    unittest.main()
