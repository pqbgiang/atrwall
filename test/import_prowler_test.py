import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from import_prowler import normalize  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
