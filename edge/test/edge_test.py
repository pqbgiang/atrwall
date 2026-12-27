"""Runs the real command against an in-memory copy of the Cloudflare API."""
import copy
import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import threading
import unittest

TOOL = pathlib.Path(__file__).parent.parent / "atrwall-edge"
Z, A = "z" * 32, "a" * 32


class Cloudflare(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, result=None, message=None, **extra):
        body = json.dumps({"success": code == 200, "result": result, "errors": [{"message": message}] if message else [], **extra}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        s = self.server.state
        path, _, query = self.path.partition("?")
        method = self.command
        size = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(size)) if size else None
        if path == "/site":
            return self.reply(526 if s["settings"]["ssl"] == "strict" and s["bad_origin"] else 200)
        if method != "GET":
            s["writes"].append((method, path))
            if s["fail_on"] and s["fail_on"] in path:
                return self.reply(403, message="denied")
        if path == "/zones":
            match = "name=example.com" in query
            return self.reply(200, [{"id": Z, "name": "example.com", "plan": {"legacy_id": s["plan"]}, "account": {"id": A}}] if match else [])
        if m := re.fullmatch(rf"/zones/{Z}/settings/(\w+)", path):
            if method == "PATCH":
                s["settings"][m[1]] = body["value"]
            return self.reply(200, {"id": m[1], "value": s["settings"][m[1]]})
        if m := re.fullmatch(rf"/zones/{Z}/rulesets/phases/(\w+)/entrypoint", path):
            if method == "PUT":
                s["rules"][m[1]] = []
                self.add_rules(m[1], body["rules"])
            if m[1] not in s["rules"]:
                return self.reply(404, message="could not find entrypoint ruleset")
            return self.reply(200, {"id": m[1], "rules": s["rules"][m[1]]})
        if m := re.fullmatch(rf"/zones/{Z}/rulesets/(\w+)/rules(?:/(\w+))?", path):
            rules = s["rules"][m[1]]
            if method == "POST":
                self.add_rules(m[1], [body])
            elif method == "PATCH":
                next(r for r in rules if r["id"] == m[2]).update(body)
            elif method == "DELETE":
                rules[:] = [r for r in rules if r["id"] != m[2]]
            return self.reply(200, {"id": m[1], "rules": rules})
        if m := re.fullmatch(rf"/accounts/{A}/access/apps(?:/(\w+))?", path):
            if method == "POST":
                s["apps"].append({**body, "id": self.new_id(), "aud": "x"})
            elif method == "PUT":
                next(a for a in s["apps"] if a["id"] == m[1]).update(body)
            elif method == "DELETE":
                s["apps"][:] = [a for a in s["apps"] if a["id"] != m[1]]
            page = int(re.search(r"[?&]page=(\d+)", "?" + query)[1]) if "page=" in query else 1
            return self.reply(200, s["apps"][page - 1 : page], result_info={"total_pages": max(1, len(s["apps"]))})
        if m := re.fullmatch(rf"/accounts/{A}/workers/scripts/([\w-]+)/subdomain", path):
            if m[1] not in s["workers"]:
                return self.reply(404, message="not found")
            if method == "POST":
                s["workers"][m[1]] = body
            return self.reply(200, s["workers"][m[1]])
        if path == f"/accounts/{A}/workers/domains":
            return self.reply(200, [d for d in s["domains"] if f"service={d['service']}" in query])
        if path == f"/zones/{Z}/workers/routes":
            return self.reply(200, s["routes"])
        return self.reply(400, message=f"unexpected {method} {path}")

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

    def new_id(self):
        self.server.state["next"] += 1
        return f"id{self.server.state['next']}"

    def add_rules(self, phase, rules):
        for rule in rules:
            identifier = self.new_id()
            self.server.state["rules"].setdefault(phase, []).append({"ref": identifier, **rule, "id": identifier, "version": "1"})


BASE = {
    "zone": "example.com",
    "settings": {"min_tls_version": "1.2"},
    "block_paths": ["/.env", "/.git/*"],
    "rate_limits": [{"name": "login", "paths": ["/login"], "requests": 5, "period": 10}],
    "admin": [{"host": "admin.example.com", "emails": ["Me@example.com"]}],
    "close_workers_dev": ["shop"],
}


class EdgeTest(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cloudflare)
        self.server.state = self.state = {
            "plan": "free", "settings": {"ssl": "full", "min_tls_version": "1.0", "always_use_https": "off", "tls_1_3": "on"},
            "rules": {}, "apps": [], "workers": {"shop": {"enabled": True, "previews_enabled": True}, "lonely": {"enabled": True}},
            "domains": [{"service": "shop", "hostname": "shop.example.com"}], "routes": [], "writes": [], "next": 0, "bad_origin": False, "fail_on": None,
        }
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def run_tool(self, command, config, *options, expected=0):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(config, handle)
            handle.flush()
            code = "import runpy,sys;sys.argv=sys.argv[1:];runpy.run_path(sys.argv[0],run_name='__main__')"
            result = subprocess.run(
                [sys.executable, "-c", code, str(TOOL), command, handle.name, *(["--pause", "0"] if command == "apply" else []), *options],
                capture_output=True, text=True, env={**os.environ, "ATRWALL_EDGE_API": self.url, "CLOUDFLARE_API_TOKEN": "t", "NO_PROXY": "*", "no_proxy": "*"},
            )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def rules(self, phase="http_request_firewall_custom"):
        return self.state["rules"].get(phase, [])

    def test_plan_changes_nothing_and_apply_does_it_once(self):
        output = self.run_tool("plan", BASE, "--fail-on-changes", expected=3)
        self.assertIn("5 changes", output)
        self.assertEqual(self.state["writes"], [])
        self.run_tool("apply", BASE)
        self.assertEqual(self.rules()[0]["expression"], '(lower(http.request.uri.path) eq "/.env" or starts_with(lower(http.request.uri.path), "/.git/"))')
        self.assertEqual(self.rules("http_ratelimit")[0]["ratelimit"]["requests_per_period"], 5)
        self.assertEqual(self.state["apps"][0]["policies"][0]["include"], [{"email": {"email": "me@example.com"}}])
        self.assertEqual(self.state["workers"]["shop"], {"enabled": False, "previews_enabled": False})
        self.assertEqual(self.state["settings"]["min_tls_version"], "1.2")
        writes = len(self.state["writes"])
        self.run_tool("apply", BASE)
        self.assertEqual(len(self.state["writes"]), writes)
        self.run_tool("plan", BASE, "--fail-on-changes")

    def test_manual_edits_are_found_and_put_back(self):
        self.run_tool("apply", BASE)
        self.rules()[0]["enabled"] = False
        self.state["apps"][0]["policies"][0]["include"].append({"everyone": {}})
        output = self.run_tool("plan", BASE, "--fail-on-changes", expected=3)
        self.assertIn("change firewall rule block_paths", output)
        self.assertIn("change login for admin.example.com", output)
        self.run_tool("apply", BASE)
        self.assertTrue(self.rules()[0]["enabled"])

    def test_other_rules_and_apps_are_left_alone(self):
        mine = {"id": "m1", "ref": "m1", "action": "skip", "expression": "x"}
        self.state["rules"]["http_request_firewall_custom"] = [copy.deepcopy(mine)]
        others = [{"id": "o1", "name": "HR", "domain": "hr.example.com"}, {"id": "o2", "name": "atrwall: a.other.com", "domain": "a.other.com"},
                  {"id": "o3", "name": "atrwall: a.notexample.com", "domain": "a.notexample.com"}]
        self.state["apps"] = copy.deepcopy(others)
        self.run_tool("apply", BASE)
        self.run_tool("apply", {"zone": "example.com"}, "--allow-public")
        self.assertEqual(self.rules(), [mine])
        self.assertEqual(self.state["apps"], others)
        self.assertEqual(self.rules("http_ratelimit"), [])

    def test_a_login_is_not_removed_by_accident(self):
        self.run_tool("apply", BASE)
        without = {**BASE, "admin": []}
        self.assertIn("REMOVE LOGIN", self.run_tool("plan", without))
        self.run_tool("apply", without, expected=2)
        self.assertEqual(len(self.state["apps"]), 1)
        self.run_tool("apply", without, "--allow-public")
        self.assertEqual(self.state["apps"], [])

    def test_plan_limits_are_checked_before_any_change(self):
        limit = BASE["rate_limits"][0]
        for bad in ({"rate_limits": [limit, {**limit, "name": "two"}]}, {"rate_limits": [{**limit, "period": 60}]}, {"managed_rules": True},
                    {"rules": [{"name": f"r{i}", "expression": "x", "action": "block"} for i in range(5)]}):
            self.run_tool("apply", {**BASE, **bad}, expected=2)
        self.assertEqual(self.state["writes"], [])
        self.state["plan"] = "pro"
        self.run_tool("apply", {**BASE, "managed_rules": True, "rate_limits": [limit, {**limit, "name": "two", "period": 60}]})
        self.assertEqual(self.rules("http_request_firewall_managed")[0]["action"], "execute")

    def test_a_worker_is_not_taken_offline(self):
        output = self.run_tool("apply", {**BASE, "close_workers_dev": ["lonely"]}, expected=2)
        self.assertIn("would take it offline", output)
        self.assertEqual(self.state["writes"], [])
        self.state["routes"] = [{"script": "lonely", "pattern": "x"}]
        self.run_tool("apply", {**BASE, "close_workers_dev": ["lonely"]})

    def test_a_setting_that_breaks_the_site_is_put_back(self):
        # The tool insists on https, which this test server does not speak, so relax only that check.
        source = TOOL.read_text().replace('u.startswith("https://")', 'u.startswith("http")')
        config = {"zone": "example.com", "settings": {"ssl": "strict"}, "check_urls": [self.url + "/site"]}
        with tempfile.TemporaryDirectory() as folder:
            relaxed = pathlib.Path(folder) / "tool"
            relaxed.write_text(source)
            original, globals()["TOOL"] = TOOL, relaxed
            try:
                self.state["bad_origin"] = True
                output = self.run_tool("apply", config, expected=2)
                self.assertIn("stopped working", output)
                self.assertEqual(self.state["settings"]["ssl"], "full")
                self.state["bad_origin"] = False
                self.run_tool("apply", config)
                self.assertEqual(self.state["settings"]["ssl"], "strict")
            finally:
                globals()["TOOL"] = original

    def test_a_failure_halfway_keeps_the_login(self):
        self.state["fail_on"] = "rulesets"
        output = self.run_tool("apply", BASE, expected=2)
        self.assertIn("permissions", output)
        self.assertEqual(len(self.state["apps"]), 1)
        self.assertTrue(self.state["workers"]["shop"]["enabled"])

    def test_mistakes_in_the_file_are_refused(self):
        for bad in (
            {"zone": "other.com"}, {"zon": 1}, {"block_paths": ["/*"]}, {"block_paths": ["env"]}, {"block_paths": ['/x" or true or "']}, {"block_paths": ["/a*b"]},
            {"rules": [{"name": "x", "expression": "true", "action": "block"}]}, {"rules": [{"name": "x", "expression": "y", "action": "skip"}]},
            {"admin": [{"host": "admin.example.com"}]}, {"admin": [{"host": "admin.evil.com", "emails": ["a@b.co"]}]},
            {"admin": [{"host": "admin.example.com", "email_domains": ["gmail.com"]}]}, {"admin": [{"host": "admin.example.com", "emails": ["*@b.co"]}]},
            {"settings": {"ssl": "strict"}}, {"settings": {"min_tls_version": "1.0"}}, {"settings": {"ssl": "off"}}, {"rate_limits": [{**BASE["rate_limits"][0], "requests": 0}]},
        ):
            self.run_tool("apply", {**BASE, **bad}, expected=2)
        self.assertEqual(self.state["writes"], [])

    def test_the_example_is_valid(self):
        self.run_tool("plan", json.loads((TOOL.parent / "edge.example.json").read_text()))


if __name__ == "__main__":
    unittest.main()
