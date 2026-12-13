#!/usr/bin/env python3
"""Companion behavioral tests: allowlist refusal, fence escape, job
artifacts+hashes, idempotent setup skip, lab dry-run plans, progress."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

import importlib.util
_src = os.environ.get("INSPECTO_COMPANION") or os.path.join(
    os.path.dirname(__file__), "..", "inspecto_companion.py")
_spec = importlib.util.spec_from_file_location("inspecto_companion", _src)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
Companion = _mod.Companion

PY = sys.executable


class CompanionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.progress = []
        self.c = Companion({
            "fences": [self.tmp],
            "profiles": {"dev": [[PY]], "lab": [["docker"], ["powershell"]]},
            "_configDir": self.tmp,
        }, progress_cb=lambda cid, s, st, line: self.progress.append((s, st)))

    def test_allowlist_refusal(self):
        with self.assertRaises(ValueError):
            self.c.cmd_exec({"profile": "dev", "argv": ["rm", "-rf", "/"]})
        with self.assertRaises(ValueError):
            self.c.cmd_exec({"profile": "nope", "argv": [PY, "-c", "pass"]})

    def test_fence_escape_refusal(self):
        with self.assertRaises(ValueError):
            self.c.cmd_file({"action": "read", "path": "/etc/passwd"})
        with self.assertRaises(ValueError):
            self.c.cmd_exec({"profile": "dev", "argv": [PY, "-c", "pass"],
                             "cwd": "/etc"})
        with self.assertRaises(ValueError):
            self.c.cmd_file({"action": "write",
                             "path": os.path.join(self.tmp, "..", "escape.txt"),
                             "base64": "aGk="})

    def test_exec_and_audit(self):
        res = self.c.cmd_exec({"profile": "dev",
                               "argv": [PY, "-c", "print('hello-companion')"]})
        self.assertEqual(res["exitCode"], 0)
        self.assertIn("hello-companion", res["stdout"])

    def test_job_artifacts_hash_progress_and_setup_skip(self):
        job = self.c.cmd_job({
            "profile": "dev", "cwd": self.tmp,
            "setup": [{"name": "python",
                       "checkArgv": [PY, "-c", "import sys; sys.exit(0)"],
                       "installArgv": [PY, "-c", "raise SystemExit(9)"]}],
            "steps": [{"name": "build",
                       "argv": [PY, "-c",
                                "open('out.txt','w').write('artifact-bytes')"]}],
            "artifacts": ["out.txt"],
        }, cid="job-1")
        self.assertTrue(job["ok"])
        self.assertTrue(job["results"][0]["skipped"])  # idempotent setup
        art = job["artifacts"][0]
        self.assertEqual(art["path"], "out.txt")
        self.assertEqual(art["sha256"],
                         hashlib.sha256(b"artifact-bytes").hexdigest())
        self.assertIn(("build", "done"), self.progress)

    def test_job_partial_failure_honest(self):
        job = self.c.cmd_job({
            "profile": "dev", "cwd": self.tmp,
            "steps": [{"name": "boom",
                       "argv": [PY, "-c", "raise SystemExit(3)"]},
                      {"name": "never",
                       "argv": [PY, "-c", "print('should not run')"]}],
        }, cid="job-2")
        self.assertFalse(job["ok"])
        self.assertEqual(job["stage"], "boom")
        self.assertEqual(len(job["results"]), 1)

    def test_file_round_trip(self):
        path = os.path.join(self.tmp, "sub", "f.bin")
        w = self.c.cmd_file({"action": "write", "path": path,
                             "base64": "aGVsbG8="})
        self.assertEqual(w["sha256"], hashlib.sha256(b"hello").hexdigest())
        r = self.c.cmd_file({"action": "read", "path": path})
        self.assertEqual(r["base64"], "aGVsbG8=")

    def test_lab_dry_run_plans(self):
        docker = self.c.cmd_lab({"provider": "docker", "action": "up",
                                 "name": "lab1", "image": "alpine:3",
                                 "ports": [8080], "dryRun": True})
        self.assertEqual(docker["plan"][0][:4],
                         ["docker", "run", "-d", "--name"])
        self.assertIn("8080:8080", docker["plan"][0])
        hv = self.c.cmd_lab({"provider": "hyperv", "action": "reset",
                             "image": "WinLab", "snapshot": "clean",
                             "dryRun": True})
        self.assertIn("Restore-VMSnapshot", hv["plan"][0][2])
        vb = self.c.cmd_lab({"provider": "virtualbox", "action": "up",
                             "image": "kali", "dryRun": True})
        self.assertEqual(vb["plan"][0][0], "VBoxManage")

    def test_kill_switch(self):
        with open(os.path.join(self.tmp, "INSPECTO-KILL"), "w") as fh:
            fh.write("stop")
        with self.assertRaises(ValueError):
            self.c.cmd_exec({"profile": "dev", "argv": [PY, "-c", "pass"]})

    def test_sysinfo_shape(self):
        info = self.c.cmd_sysinfo({})
        self.assertIn("tools", info)
        self.assertEqual(info["profiles"], ["dev", "lab"])
        self.assertFalse(info["killSwitched"])



    def test_wand_tool_scope_warn_and_log_default_strict_blocks(self):
        # Permissive default: empty scope allows, out-of-scope warns
        # and still runs (httpx binary absent here, run still returns).
        out = self.c.cmd_tools({"action": "run", "tool": "httpx",
                                "targets": ["https://anything.example/"]})
        self.assertEqual(out["scopeWarnings"], [])
        out = self.c.cmd_tools({"action": "run", "tool": "httpx",
                                "targets": ["https://evil.example/"],
                                "scope": ["allowed.example"]})
        self.assertEqual(len(out["scopeWarnings"]), 1)
        self.assertIn("scope warning", out["scopeWarnings"][0])
        # Strict mode still refuses before exec.
        with self.assertRaises(ValueError) as ctx:
            self.c.cmd_tools({"action": "run", "tool": "nuclei",
                              "targets": ["https://evil.example/"],
                              "scope": ["allowed.example"],
                              "scopeMode": "strict"})
        self.assertIn("scope fence refused", str(ctx.exception))
        # Lookalike suffix must not pass.
        self.assertFalse(_mod.scope_allows(
            ["allowed.example"], "https://notallowed.example/"))
        self.assertTrue(_mod.scope_allows(
            ["allowed.example"], "https://api.allowed.example/x"))

    def test_wand_scope_config_distance_warn_and_strict(self):
        # Imported scope config (Inspecto scope_import shape): warn by
        # match distance, block only in explicit strict mode.
        config = {
            "kind": "inspecto-scope-config", "version": 1,
            "scopeMode": "warn",
            "rules": [
                {"kind": "exact", "host": "app.acme.example",
                 "pathPrefix": None, "pattern": "^app\\.acme\\.example$"},
                {"kind": "wildcard", "host": "acme.example",
                 "pathPrefix": None},
                {"kind": "cidr", "cidr": "203.0.113.0/24", "version": 4},
            ],
            "exclusions": [
                {"kind": "exact", "host": "admin.acme.example",
                 "pathPrefix": None},
            ],
            "needsManualReview": [],
        }
        m = _mod.match_scope_config
        self.assertEqual(m(config, "https://app.acme.example/x")["distance"], 0)
        self.assertEqual(m(config, "https://api.acme.example/x")["distance"], 1)
        apex = m(config, "https://acme.example/x")
        self.assertEqual(apex["distance"], 2)
        self.assertFalse(apex["inScope"], "wildcard must not match apex")
        self.assertEqual(m(config, "https://unrelated.test/x")["distance"], 3)
        excluded = m(config, "https://admin.acme.example/x")
        self.assertTrue(excluded["excluded"])
        self.assertEqual(m(config, "https://203.0.113.9/x")["distance"], 0)
        self.assertEqual(m(config, "https://203.0.114.9/x")["distance"], 3)
        # scope_check integration through cmd_tools.
        out = self.c.cmd_tools({"action": "run", "tool": "httpx",
                                "targets": ["https://api.acme.example/"],
                                "scopeConfig": config})
        self.assertEqual(out["scopeWarnings"], [])
        out = self.c.cmd_tools({"action": "run", "tool": "httpx",
                                "targets": ["https://unrelated.test/"],
                                "scopeConfig": config})
        self.assertEqual(len(out["scopeWarnings"]), 1)
        self.assertIn("distance 3", out["scopeWarnings"][0])
        with self.assertRaises(ValueError) as ctx:
            self.c.cmd_tools({"action": "run", "tool": "nuclei",
                              "targets": ["https://unrelated.test/"],
                              "scopeConfig": config,
                              "scopeMode": "strict"})
        self.assertIn("scope fence refused", str(ctx.exception))

    def test_wand_tool_parsers_structured_findings(self):
        nuclei = _mod.parse_tool_output("nuclei", "\n".join([
            json.dumps({"template-id": "cve-x",
                        "info": {"name": "X", "severity": "high"},
                        "matched-at": "https://allowed.example/a"}),
            "not json"]))
        self.assertEqual(nuclei[0]["severity"], "high")
        self.assertEqual(nuclei[0]["template"], "cve-x")
        httpx = _mod.parse_tool_output("httpx", json.dumps(
            {"url": "https://allowed.example", "status_code": 200,
             "title": "Hi", "tech": ["nginx"]}))
        self.assertEqual(httpx[0]["status"], 200)
        ffuf = _mod.parse_tool_output("ffuf", json.dumps(
            {"results": [{"url": "https://allowed.example/admin",
                          "status": 200, "length": 123}]}))
        self.assertEqual(ffuf[0]["status"], 200)
        naabu = _mod.parse_tool_output("naabu", json.dumps(
            {"host": "allowed.example", "ip": "203.0.113.1", "port": 443}))
        self.assertEqual(naabu[0]["port"], 443)

    def test_wand_tool_detect_and_rate_cap_in_argv(self):
        listed = self.c.cmd_tools({"action": "list"})
        names = {t["tool"] for t in listed["tools"]}
        self.assertEqual(names, {"nuclei", "httpx", "subfinder", "katana",
                                 "ffuf", "naabu", "dalfox", "dnsx", "interactsh-client"})
        argv = _mod.TOOL_PROFILES["nuclei"]["argv"](
            ["https://allowed.example"], 10)
        self.assertIn("-rl", argv)
        self.assertEqual(argv[argv.index("-rl") + 1], "10")
        # extraArgs are refused: argv is a fixed template.
        with self.assertRaises(ValueError):
            self.c.cmd_tools({"action": "run", "tool": "httpx",
                              "targets": ["https://allowed.example"],
                              "scope": ["allowed.example"],
                              "extraArgs": ["--evil"]})

    def test_wand_cron_due_add_run_and_persist(self):
        added = self.c.cmd_cron({"action": "add", "entry": {
            "name": "nightly-probe", "profile": "dev",
            "argv": [PY, "-c", "print('cron-ran')"],
            "intervalSec": 60}})
        self.assertEqual(added["added"]["name"], "nightly-probe")
        ran = self.c.cmd_cron({"action": "run_due"})["ran"]
        self.assertEqual(ran, ["nightly-probe"])
        # Not due again immediately.
        self.assertEqual(self.c.cmd_cron({"action": "run_due"})["ran"], [])
        listed = self.c.cmd_cron({"action": "list"})["entries"]
        entry = next(e for e in listed if e["name"] == "nightly-probe")
        self.assertTrue(entry["lastResult"]["ok"])
        # Tool cron entries need scope only in strict mode.
        added_tool = self.c.cmd_cron({"action": "add", "entry": {
            "name": "tool-no-scope", "tool": "nuclei",
            "targets": ["https://allowed.example"]}})
        self.assertEqual(added_tool["added"]["name"], "tool-no-scope")
        with self.assertRaises(ValueError):
            self.c.cmd_cron({"action": "add", "entry": {
                "name": "bad", "tool": "nuclei", "scopeMode": "strict",
                "targets": ["https://allowed.example"]}})

    def test_tier10_recon_preset_dry_run_and_integrity(self):
        out = self.c.cmd_recon({"preset": "standard", "dryRun": True,
                                "targets": ["example.com"], "eventBudget": 50})
        self.assertEqual([m["tool"] for m in out["plan"]],
                         ["subfinder", "dnsx", "httpx", "katana"])
        self.assertEqual(out["eventBudget"], 50)
        with self.assertRaises(ValueError):
            self.c.cmd_recon({"preset": "light", "targets": ["exa..."]})

    def test_tool_detect_broken_binary_is_not_installed(self):
        # A file on PATH whose version probe fails must never read as
        # ready - installed requires the binary to actually run.
        orig_which = _mod.shutil.which
        orig_run = _mod.Companion._run_fixed
        _mod.shutil.which = lambda name: "/fake/" + name
        _mod.Companion._run_fixed = lambda self, argv, timeout=60, \
            cwd=None: {"exitCode": 1, "timedOut": False, "stdout": "",
                       "stderr": "exec format error", "durationSec": 0.1}
        try:
            out = self.c.tool_detect("httpx")
        finally:
            _mod.shutil.which = orig_which
            _mod.Companion._run_fixed = orig_run
        self.assertTrue(out["found"])
        self.assertFalse(out["installed"])
        self.assertFalse(out["verified"])
        self.assertEqual(out["probeExitCode"], 1)

    def test_refresh_process_path_merges_registry_and_go_bin(self):
        env = {"PATH": "/usr/bin", "GOPATH": "/opt/gopath"}
        merged = _mod.refresh_process_path(
            env=env, registry_reader=lambda: ["/opt/go/bin"],
            home="/home/tester")
        entries = merged.split(os.pathsep)
        self.assertIn("/opt/go/bin", entries)
        self.assertIn("/opt/gopath/bin", entries)
        self.assertIn(os.path.join("/home/tester", "go", "bin"), entries)
        self.assertEqual(env["PATH"], merged)

    def test_wand_sysinfo_names_wand(self):
        info = self.c.cmd_sysinfo({})
        self.assertEqual(info["name"], "Inspecto Wand")
        self.assertEqual(info["version"], "3.8.5")


    def test_tier8_oast_register_correlate_and_fence(self):
        warned = self.c.cmd_oast({"action": "register",
                                  "domain": "oast.example",
                                  "target": "https://evil.example/",
                                  "scope": ["allowed.example"]})
        self.assertEqual(len(warned["scopeWarnings"]), 1)
        with self.assertRaises(ValueError):
            self.c.cmd_oast({"action": "register",
                             "domain": "oast.example",
                             "target": "https://evil.example/",
                             "scope": ["allowed.example"],
                             "scopeMode": "strict"})
        reg = self.c.cmd_oast({"action": "register",
                               "domain": "oast.example", "lane": "lane1",
                               "probeId": "ssrf-1",
                               "target": "https://allowed.example/fetch",
                               "scope": ["allowed.example"]})
        probe = reg["probe"]
        corr = probe["correlationId"]
        self.assertEqual(probe["payloads"]["dns"],
                         corr + ".oast.example")
        lines = [
            json.dumps({"protocol": "dns",
                        "full-id": corr + ".oast.example",
                        "remote-address": "203.0.113.9",
                        "timestamp": "2026-12-13T00:00:00Z"}),
            json.dumps({"protocol": "http",
                        "full-id": "unknown.oast.example"}),
            "not json",
        ]
        poll = self.c.cmd_oast({"action": "poll", "interactions": lines})
        self.assertEqual(len(poll["hits"]), 2)
        self.assertEqual(len(poll["correlated"]), 1)
        self.assertEqual(poll["correlated"][0]["probe"]["probeId"],
                         "ssrf-1")
        self.assertEqual(poll["correlated"][0]["protocol"], "dns")

    def test_tier8_race_and_parser_scope_warn_and_strict(self):
        with self.assertRaises(ValueError):
            self.c.cmd_race({"url": "https://evil.example/redeem",
                             "scope": ["allowed.example"],
                             "scopeMode": "strict"})
        with self.assertRaises(ValueError):
            self.c.cmd_parser({"baseUrl": "https://evil.example",
                               "scope": ["allowed.example"],
                               "scopeMode": "strict"})
        # Permissive: warning recorded, command proceeds (local target
        # refused fast by connection, still returns a result shape).
        out = self.c.cmd_parser(
            {"baseUrl": "http://127.0.0.1:9",
             "scope": ["allowed.example"]})
        self.assertEqual(len(out["scopeWarnings"]), 1)

    def test_tier8_race_burst_against_local_server(self):
        import http.server
        import threading
        hits = {"n": 0, "lock": threading.Lock()}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                with hits["lock"]:
                    hits["n"] += 1
                    n = hits["n"]
                code = 200 if n == 1 else 409
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"{}")

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps({"n": hits["n"]}).encode())

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            result = self.c.cmd_race({
                "url": "http://127.0.0.1:%d/redeem" % port,
                "scope": ["127.0.0.1"], "count": 8,
                "stateUrl": "http://127.0.0.1:%d/state" % port})
        finally:
            server.shutdown()
        self.assertEqual(result["statuses"].get("200"), 1)
        self.assertEqual(result["statuses"].get("409"), 7)
        self.assertFalse(result["singlePacket"])
        self.assertTrue(result["stateChanged"])
        self.assertIsNotNone(result["startSpreadMs"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
