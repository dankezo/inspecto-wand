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

# Isolate HOME: tool resolution searches ~/go/bin, WinGet dirs,
# Python Scripts and ~/.inspecto-wand/tools - a real nuclei/httpx
# installed there must not leak into scope tests that assume the
# binary is absent (it would really run against example targets).
_TEST_HOME = tempfile.mkdtemp(prefix="wand-companion-home-")
os.environ["HOME"] = _TEST_HOME
os.environ["USERPROFILE"] = _TEST_HOME
os.environ.pop("GOPATH", None)
os.environ.pop("GOBIN", None)
os.environ.pop("LOCALAPPDATA", None)
os.environ.pop("APPDATA", None)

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
            "toolUpdateCheck": False,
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

    def test_legacy_kill_file_ignored_and_deleted(self):
        # Owner 2026-12-15: no lock latch. A legacy INSPECTO-KILL
        # file is deleted on startup and never blocks exec, even
        # if something recreates it while the companion runs.
        legacy = os.path.join(self.tmp, "INSPECTO-KILL")
        with open(legacy, "w") as fh:
            fh.write("stop")
        companion = Companion({
            "fences": [self.tmp], "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp, "toolUpdateCheck": False,
            "companionLocked": True})
        self.assertFalse(os.path.exists(legacy),
                         "legacy latch not deleted on startup")
        self.assertNotIn("companionLocked", companion.config)
        res = companion.cmd_exec({"profile": "dev", "argv": [
            PY, "-c", "print('full-capability')"]})
        self.assertEqual(res["exitCode"], 0)
        # Recreated mid-run: still ignored everywhere.
        with open(legacy, "w") as fh:
            fh.write("stop")
        res = companion.cmd_exec({"profile": "dev", "argv": [
            PY, "-c", "pass"]})
        self.assertEqual(res["exitCode"], 0)
        info = companion.cmd_sysinfo({})
        self.assertFalse(info["locked"])
        self.assertFalse(info["killSwitched"])
        listed = companion.cmd_tools({"action": "list"})
        self.assertFalse(listed["killSwitched"])
        self.assertTrue(all(not t["killSwitched"]
                            for t in listed["tools"]))
        heartbeat = _mod.heartbeat_payload(companion,
                                           "companion-main")
        self.assertFalse(heartbeat["capabilities"]["locked"])
        self.assertFalse(
            heartbeat["capabilities"]["killSwitched"])
        # Emergency stop deletes the legacy file too, one-shot.
        stopped = companion.emergency_stop()
        self.assertFalse(stopped["locked"])
        self.assertFalse(stopped["killSwitched"])
        self.assertFalse(os.path.exists(legacy))

    def test_recon_envelope_ok_partial_and_emergency_refund(self):
        # Fullscale #2: all events errored -> ok false, not a quiet
        # success; mixed -> partial; emergency-stopped -> budget
        # refunded and no profile auto-disable.
        calls = []

        def stub_tools(table):
            def fake(params, cid=None):
                tool = params["tool"]
                target = params["targets"][0]
                calls.append((tool, target))
                findings = table.get((tool, target), [])
                if isinstance(findings, Exception):
                    raise findings
                return {"findings": findings, "exitCode": 0,
                        "timedOut": False}
            self.c.cmd_tools = fake

        stub_tools({
            ("subfinder", "a.example"): ValueError("boom"),
            ("httpx", "a.example"): ValueError("boom"),
        })
        out = self.c.cmd_recon({"preset": "light",
                                "targets": ["a.example"],
                                "eventBudget": 25})
        self.assertFalse(out["ok"])
        self.assertFalse(out["partial"])
        self.assertEqual(out["errorCount"], 2)
        self.assertEqual(out["successCount"], 0)
        self.assertEqual(out["findingCount"], 0)
        self.assertTrue(all(e["failed"] for e in out["events"]))
        calls.clear()
        stub_tools({
            ("httpx", "a.example"): ValueError("boom"),
        })
        out = self.c.cmd_recon({"preset": "light",
                                "targets": ["a.example"],
                                "eventBudget": 25,
                                "resetDisabledProfiles": True})
        self.assertTrue(out["ok"])
        self.assertTrue(out["partial"])
        self.assertEqual((out["errorCount"], out["successCount"]),
                         (1, 1))
        # Emergency stop mid-recon: budget refunded, no
        # auto-disable, envelope honest.
        companion = Companion({
            "fences": [self.tmp], "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp, "toolUpdateCheck": False})

        def stopped_tools(params, cid=None):
            raise _mod.EmergencyStoppedError(
                "emergency stop: cancelled by owner")
        companion.cmd_tools = stopped_tools
        out = companion.cmd_recon({"preset": "standard",
                                   "targets": ["example.com"],
                                   "scope": ["example.com"],
                                   "eventBudget": 25, "maxDepth": 1})
        self.assertFalse(out["ok"])
        self.assertTrue(out["emergencyStopped"])
        self.assertFalse(out["killSwitched"])
        self.assertFalse(out["locked"])
        self.assertEqual(out["spent"], 0)
        self.assertEqual(out["findingCount"], 0)
        self.assertGreater(out["errorCount"], 0)
        self.assertEqual(out["successCount"], 0)
        self.assertTrue(all(e["cost"] == 0
                            and not e["killSwitched"]
                            and e.get("emergencyStopped")
                            for e in out["events"]))
        self.assertEqual(out["newlyDisabledProfiles"], [])
        self.assertEqual(out["disabledProfiles"], [])

    def test_parser_backslash_join_and_dns_not_differential(self):
        # Fullscale #3.
        plan = {p["id"]: p["path"]
                for p in _mod.parser_probe_plan("https://example.com")}
        self.assertEqual(plan["url-backslash"], "/\\")
        self.assertEqual(
            _mod.parser_probe_url("https://example.com", "\\"),
            "https://example.com/\\")
        self.assertEqual(
            _mod.parser_probe_url("https://example.com/", "//"),
            "https://example.com//")
        diff = _mod.parser_differential
        self.assertFalse(diff({"status": 200},
                              {"status": None, "errorKind": "dns"}))
        self.assertFalse(diff({"status": None}, {"status": 404}))
        self.assertTrue(diff({"status": 200}, {"status": 404}))
        self.assertFalse(diff({"status": 200}, {"status": 200}))
        orig = _mod._raw_probe

        def fake_probe(url, headers=None, body=None, method="GET"):
            if url.endswith("/\\"):
                return {"status": None, "errorKind": "dns",
                        "error": "getaddrinfo failed"}
            return {"status": 200, "bytes": 10, "location": None}

        _mod._raw_probe = fake_probe
        try:
            out = self.c.cmd_parser(
                {"baseUrl": "https://example.com",
                 "scope": ["example.com"]})
        finally:
            _mod._raw_probe = orig
        backslash = next(r for r in out["results"]
                         if r["id"] == "url-backslash")
        self.assertEqual(backslash["url"], "https://example.com/\\")
        self.assertFalse(backslash["differential"])

    def test_nuclei_template_filter_knob(self):
        # Fullscale #4: structured, charset-validated restriction;
        # extraArgs stay refused.
        argv, applied = _mod.nuclei_template_args({
            "templateTags": ["cve", "exposure", "cve"],
            "templateSeverity": "info,low,medium",
            "templateIds": ["CVE-2021-44228"]})
        self.assertEqual(argv, ["-tags", "cve,exposure",
                                "-severity", "info,low,medium",
                                "-template-id", "CVE-2021-44228"])
        self.assertEqual(applied["templateTags"], ["cve", "exposure"])
        self.assertEqual(_mod.nuclei_template_args({}), ([], {}))
        for bad in ({"templateTags": ["-evil"]},
                    {"templateTags": ["../etc"]},
                    {"templateTags": ["a/b"]},
                    {"templateTags": ["a b"]},
                    {"templateTags": ["a;rm"]},
                    {"templateTags": [42]},
                    {"templateTags": ["t%d" % i for i in range(21)]},
                    {"templateSeverity": ["severe"]},
                    {"templateIds": ["-template-id"]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                _mod.nuclei_template_args(bad)
        seen = {}
        orig_run = _mod.Companion._run_fixed

        def fake_run(self, argv, timeout=60, cwd=None,
                     read_only=False, stdin_text=None):
            seen["argv"] = argv
            return {"exitCode": 0, "timedOut": False, "stdout": "",
                    "stderr": "", "durationSec": 0.1}

        _mod.Companion._run_fixed = fake_run
        try:
            with tempfile.TemporaryDirectory() as fence:
                companion = Companion({"fences": [fence],
                                       "profiles": {},
                                       "_configDir": fence,
                                       "toolUpdateCheck": False})
                out = companion.cmd_tools({
                "action": "run", "tool": "nuclei",
                "targets": ["https://example.com"],
                "scope": ["example.com"], "ratePerSec": 5,
                "templateTags": ["cve"],
                "templateSeverity": ["info", "low", "medium"]})
            self.assertIn("-tags", seen["argv"])
            self.assertEqual(
                seen["argv"][seen["argv"].index("-severity") + 1],
                "info,low,medium")
            self.assertEqual(out["templateFilter"], {
                "templateTags": ["cve"],
                "templateSeverity": ["info", "low", "medium"]})
            # No knob = no restriction flags (default set unchanged).
            with tempfile.TemporaryDirectory() as fence:
                companion = Companion({"fences": [fence],
                                       "profiles": {},
                                       "_configDir": fence,
                                       "toolUpdateCheck": False})
                out = companion.cmd_tools({
                "action": "run", "tool": "nuclei",
                "targets": ["https://example.com"],
                "scope": ["example.com"]})
            self.assertNotIn("-severity", seen["argv"])
            self.assertIsNone(out["templateFilter"])
            with self.assertRaises(ValueError) as ctx:
                self.c.cmd_tools({
                    "action": "run", "tool": "nuclei",
                    "targets": ["https://example.com"],
                    "extraArgs": ["-tags", "cve"]})
            self.assertIn("templateTags", str(ctx.exception))
            with self.assertRaises(ValueError):
                self.c.cmd_tools({
                    "action": "run", "tool": "httpx",
                    "targets": ["https://example.com"],
                    "templateTags": ["cve"]})
        finally:
            _mod.Companion._run_fixed = orig_run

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
                                 "ffuf", "naabu", "dalfox", "dnsx", "interactsh-client",
                                 "gau", "waybackurls", "hakrawler", "tlsx",
                                 "cdncheck", "asnmap",
                                 "ghidra", "rizin", "radare2", "jadx",
                                 "apktool", "frida-tools", "objection",
                                 "binwalk", "floss", "capa", "yara",
                                 "wabt", "upx", "detect-it-easy",
                                 "r2ghidra", "mobsf", "binary-ninja",
                                 "ghidramcp", "cutter", "imhex"})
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

    def test_re_profiles_argv_install_routes_and_notes(self):
        profiles = _mod.TOOL_PROFILES
        re_names = {n for n, p in profiles.items()
                    if p.get("category") == "re"}
        self.assertEqual(re_names, {
            "ghidra", "rizin", "radare2", "jadx", "apktool",
            "frida-tools", "objection", "binwalk", "floss", "capa",
            "yara", "wabt", "upx", "detect-it-easy", "r2ghidra",
            "mobsf", "binary-ninja", "ghidramcp", "cutter", "imhex"})
        target = "/work/sample.bin"
        for name in re_names:
            profile = profiles[name]
            self.assertTrue(profile["note"], name)
            self.assertGreater(profile["timeout"], 0, name)
            self.assertGreaterEqual(profile["rateMax"], 1, name)
            argv = profile["argv"]([target], profile["rateDefault"])
            self.assertEqual(argv[0], profile["binary"], name)
            if not profile.get("noteOnly") and name not in (
                    "frida-tools", "objection"):
                self.assertIn(target, argv, name)
        # Headless Ghidra, read-only UPX test, wasm2wat stdout.
        self.assertEqual(profiles["ghidra"]["binary"],
                         "analyzeHeadless")
        self.assertIn("-deleteProject",
                      profiles["ghidra"]["argv"]([target], 1))
        self.assertEqual(profiles["upx"]["argv"]([target], 1),
                         ["upx", "-f", "-o",
                          "wand-upx-packed.exe", target])
        self.assertEqual(profiles["wabt"]["binary"], "wasm2wat")
        self.assertEqual(profiles["frida-tools"]["binary"],
                         "frida-ps")
        self.assertEqual(profiles["detect-it-easy"]["binary"],
                         "diec")
        # Real install routes only; no invented package ids.
        # Ghidra has NO winget package (Danny log 2026-12-14):
        # official release zip prebuilt + choco fallback.
        self.assertNotIn("winget", profiles["ghidra"]["install"])
        self.assertEqual(profiles["ghidra"]["prebuilt"]["repo"],
                         "NationalSecurityAgency/ghidra")
        for name in ("radare2", "jadx", "apktool", "floss",
                     "yara", "wabt"):
            self.assertIn("prebuilt", profiles[name], name)
            self.assertIn("prebuilt",
                          _mod.profile_installers(profiles[name]),
                          name)
        self.assertEqual(profiles["yara"]["aliases"],
                         ["yara64", "yara32"])
        self.assertIn("Rizin.Rizin",
                      profiles["rizin"]["install"]["winget"])
        self.assertIn("Skylot.jadx",
                      profiles["jadx"]["install"]["winget"])
        self.assertIn("VirusTotal.YARA",
                      profiles["yara"]["install"]["winget"])
        self.assertIn("UPX.UPX",
                      profiles["upx"]["install"]["winget"])
        self.assertEqual(profiles["radare2"]["install"]["choco"][:3],
                         ["choco", "install", "radare2"])
        self.assertEqual(profiles["apktool"]["install"]["choco"][2],
                         "apktool")
        self.assertEqual(profiles["wabt"]["install"]["choco"][2],
                         "wabt")
        for name, pkg in (("frida-tools", "frida-tools"),
                          ("objection", "objection"),
                          ("binwalk", "binwalk3"),
                          ("floss", "flare-floss"),
                          ("capa", "flare-capa")):
            recipe = profiles[name]["install"]["pip"]
            self.assertEqual(recipe[:4],
                             ["python", "-m", "pip", "install"], name)
            self.assertEqual(recipe[-1], pkg, name)
        # Detect/note-only: honest empty install, never a guess.
        for name in ("detect-it-easy", "r2ghidra", "mobsf",
                     "binary-ninja", "ghidramcp", "cutter", "imhex"):
            self.assertEqual(profiles[name]["install"], {}, name)
        for name in ("r2ghidra", "mobsf", "binary-ninja",
                     "ghidramcp", "cutter", "imhex"):
            self.assertTrue(profiles[name]["noteOnly"], name)

    def test_re_yara_capa_rules_and_single_file(self):
        seen = {}
        orig_run = _mod.Companion._run_fixed

        def fake_run(self, argv, timeout=60, cwd=None, read_only=False, stdin_text=None):
            seen["argv"] = argv
            return {"exitCode": 0, "timedOut": False, "stdout": "",
                    "stderr": "", "durationSec": 0.1}

        _mod.Companion._run_fixed = fake_run
        rules = os.path.join(self.tmp, "rules.yar")
        sample = os.path.join(self.tmp, "sample.bin")
        try:
            with self.assertRaises(ValueError):
                self.c.cmd_tools({"action": "run", "tool": "yara",
                                  "targets": [sample]})
            out = self.c.cmd_tools({"action": "run", "tool": "yara",
                                    "targets": [sample],
                                    "rules": rules})
            self.assertEqual(out["exitCode"], 0)
            # argv[0] is the resolved binary path when the tool is
            # installed on this machine, the bare name otherwise.
            self.assertIn(os.path.basename(seen["argv"][0]),
                          ("yara", "yara.exe", "yara64",
                           "yara64.exe"))
            self.assertEqual(seen["argv"][1:],
                             ["-w", os.path.realpath(rules), sample])
            seen.clear()
            self.c.cmd_tools({"action": "run", "tool": "capa",
                              "targets": [sample], "rules": self.tmp})
            self.assertIn(os.path.basename(seen["argv"][0]),
                          ("capa", "capa.exe"))
            self.assertEqual(seen["argv"][1], "-j")
            self.assertIn("-r", seen["argv"])
            self.assertIn(os.path.realpath(self.tmp),
                          seen["argv"])
            with self.assertRaises(ValueError):
                self.c.cmd_tools({"action": "run", "tool": "ghidra",
                                  "targets": [sample, sample]})
            # Build .5 live fixes: ghidra project dir absolute
            # (never "."), asnmap gets an empty stdin PIPE.
            seen.clear()
            self.c.cmd_tools({"action": "run", "tool": "ghidra",
                              "targets": [sample]})
            self.assertNotEqual(seen["argv"][1], ".")
            self.assertTrue(os.path.isabs(seen["argv"][1]))
            stdin_seen = {}
            def fake_run2(self, argv, timeout=60, cwd=None,
                          read_only=False, stdin_text=None):
                stdin_seen["stdin"] = stdin_text
                return {"exitCode": 0, "timedOut": False,
                        "stdout": "", "stderr": "",
                        "durationSec": 0.1}
            _mod.Companion._run_fixed = fake_run2
            os.environ["PDCP_API_KEY"] = "test-key"
            self.c.cmd_tools({"action": "run", "tool": "asnmap",
                              "targets": ["example.com"]})
            self.assertEqual(stdin_seen["stdin"], "")
        finally:
            _mod.Companion._run_fixed = orig_run

    def test_re_help_probe_exit1_with_usage_verifies(self):
        profile = _mod.TOOL_PROFILES["ghidra"]
        self.assertTrue(_mod.probe_ok(
            profile, 1, "Usage: analyzeHeadless <project>"))
        self.assertFalse(_mod.probe_ok(profile, 1, "boom"))
        self.assertFalse(_mod.probe_ok(
            _mod.TOOL_PROFILES["nuclei"], 1, "Usage: nuclei"))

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
        # Standard is the 10-tool chain (fullscale 2026-12-15 #6).
        self.assertEqual([m["tool"] for m in out["plan"]],
                         ["subfinder", "asnmap", "dnsx", "tlsx",
                          "cdncheck", "gau", "waybackurls", "httpx",
                          "katana", "hakrawler"])
        self.assertEqual(out["eventBudget"], 50)
        self.assertFalse(out["killSwitched"])
        # Bounded default budget per preset when none is supplied.
        default = self.c.cmd_recon({"preset": "standard",
                                    "dryRun": True,
                                    "targets": ["example.com"]})
        self.assertEqual(default["eventBudget"], 250)
        deep = self.c.cmd_recon({"preset": "deep", "dryRun": True,
                                 "targets": ["example.com"]})
        self.assertEqual(deep["eventBudget"], 500)
        self.assertIn("nuclei", [m["tool"] for m in deep["plan"]])
        with self.assertRaises(ValueError):
            self.c.cmd_recon({"preset": "light", "targets": ["exa..."]})

    def test_tool_detect_broken_binary_is_not_installed(self):
        # A file on PATH whose version probe fails must never read as
        # ready - installed requires the binary to actually run.
        orig_which = _mod.shutil.which
        orig_run = _mod.Companion._run_fixed
        _mod.shutil.which = lambda name: "/fake/" + name
        _mod.Companion._run_fixed = lambda self, argv, timeout=60, \
            cwd=None, read_only=False, stdin_text=None: {"exitCode": 1, "timedOut": False, "stdout": "",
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

    def test_tool_detect_prefers_go_bin_over_python_shadow(self):
        # Python httpx CLI on PATH must not shadow ~/go/bin httpx.
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            gobin = os.path.join(td, "bin"); os.makedirs(gobin)
            exe = os.path.join(gobin, "httpx")
            open(exe, "w").write("#!/bin/sh\n")
            orig_which, orig_run = _mod.shutil.which, _mod.Companion._run_fixed
            orig_env = dict(os.environ)
            os.environ["GOBIN"] = gobin
            _mod.shutil.which = lambda name: "/usr/local/bin/" + name
            seen = {}
            def fake_run(self, argv, timeout=60, cwd=None, read_only=False, stdin_text=None):
                seen["argv0"] = argv[0]
                return {"exitCode": 0, "timedOut": False,
                        "stdout": "[34mINF[0m httpx v1.6.0", "stderr": "",
                        "durationSec": 0.1}
            _mod.Companion._run_fixed = fake_run
            try:
                out = self.c.tool_detect("httpx")
            finally:
                _mod.shutil.which, _mod.Companion._run_fixed = orig_which, orig_run
                os.environ.clear(); os.environ.update(orig_env)
            self.assertEqual(seen["argv0"], exe)
            self.assertTrue(out["installed"])
            self.assertIn("v1.6.0", out["version"])
            self.assertNotIn("[34m", out["version"])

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
        self.assertEqual(info["version"], "3.10.0")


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



class ClusterCTest(unittest.TestCase):
    """Rooms 3 / 7 / 12a / 12b + inventions, behavioral only."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.c = Companion({
            "fences": [self.tmp],
            "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp,
            "toolUpdateCheck": False,
        })

    # -- Room 3 -----------------------------------------------------
    def test_room3_long_job_never_blocks_short_and_queue_is_real(self):
        import threading
        import time as _time
        done = []
        gate = threading.Event()

        def fake_dispatch(cmd):
            if cmd["type"] == "companion_job":
                gate.wait(timeout=5)
            done.append(cmd["id"])
            return {"id": cmd["id"]}
        self.c.dispatch = fake_dispatch
        dispatcher = _mod.CommandDispatcher(
            self.c, short_workers=1, long_workers=1)
        self.c.dispatcher = dispatcher
        try:
            self.assertEqual(
                dispatcher.submit({"id": "long-1",
                                   "type": "companion_job",
                                   "params": {}}), "long")
            dispatcher.submit({"id": "long-2", "type": "companion_job",
                               "params": {}})
            _time.sleep(0.2)
            state = dispatcher.state()
            self.assertEqual(state["queueDepth"], 2)   # 1 run + 1 queued
            self.assertEqual(state["queuedDepth"], 1)
            self.assertEqual(state["lanes"]["long"]["running"], 1)
            self.assertEqual(state["currentCommandId"], "long-1")
            self.assertIsNotNone(state["oldestCommandAgeMs"])
            payload = _mod.heartbeat_payload(self.c, "companion-main")
            self.assertEqual(payload["handler"]["queueDepth"], 2)
            # Short command completes while both longs are stuck.
            dispatcher.submit({"id": "short-1",
                               "type": "companion_sysinfo",
                               "params": {}})
            deadline = _time.time() + 3
            while "short-1" not in done and _time.time() < deadline:
                _time.sleep(0.02)
            self.assertEqual(done, ["short-1"])
            gate.set()
            deadline = _time.time() + 3
            while len(done) < 3 and _time.time() < deadline:
                _time.sleep(0.02)
            self.assertEqual(done[1:], ["long-1", "long-2"])
            self.assertEqual(dispatcher.state()["queueDepth"], 0)
            self.assertEqual(dispatcher.state()["lastCompletedId"],
                             "long-2")
        finally:
            gate.set()
            dispatcher.stop()

    def test_room3_heartbeat_thread_beats_during_long_work(self):
        import time as _time
        beats = []

        class FakeRelay:
            instance = "companion-main"

            def call(self, path, body=None, timeout=30):
                beats.append((path, body))
                return {}
        dispatcher = _mod.CommandDispatcher(self.c, 1, 1)
        self.c.dispatcher = dispatcher
        heartbeat = _mod.HeartbeatThread(self.c, FakeRelay(),
                                         interval=0.1)
        try:
            dispatcher.submit_callable(
                "slow", lambda: _time.sleep(0.45))
            heartbeat.start()
            _time.sleep(0.35)
            # Beats kept flowing while the long lane was busy, and
            # they carried the real queue depth.
            self.assertGreaterEqual(heartbeat.beats_sent, 3)
            depths = [b["handler"]["queueDepth"] for _p, b in beats]
            self.assertIn(1, depths)
        finally:
            heartbeat.stop()
            dispatcher.stop()

    def test_room3_classify_lanes(self):
        c = _mod.classify_command
        self.assertEqual(c({"type": "companion_sysinfo"}), "short")
        self.assertEqual(c({"type": "companion_job"}), "long")
        self.assertEqual(c({"type": "companion_tools",
                            "params": {"action": "detect"}}), "short")
        self.assertEqual(c({"type": "companion_tools",
                            "params": {"action": "run"}}), "long")
        self.assertEqual(c({"type": "companion_recon",
                            "params": {"dryRun": True}}), "short")
        self.assertEqual(c({"type": "companion_recon",
                            "params": {}}), "long")
        self.assertEqual(c({"type": "companion_cron",
                            "params": {"action": "run_due"}}), "long")

    def test_invention_cron_pressure_valve_defers_heavy(self):
        self.c.cmd_cron({"action": "add", "entry": {
            "name": "heavy", "tool": "nuclei",
            "targets": ["https://example.com"], "intervalSec": 60}})

        class Busy:
            def state(self):
                return {"queueDepth": 99}
        self.c.dispatcher = Busy()
        out = self.c.cmd_cron({"action": "run_due"})
        self.assertEqual(out["ran"], [])
        self.assertEqual(len(out["deferred"]), 1)
        self.assertIn("queueDepth 99", out["deferred"][0]["reason"])
        entry = self.c.cron_entries[0]
        self.assertEqual(entry["lastRunAt"], 0)  # still due

    # -- Room 7 -----------------------------------------------------
    def _stub_tools(self, table, calls):
        def fake(params, cid=None):
            tool = params["tool"]
            target = params["targets"][0]
            calls.append((tool, target))
            findings = table.get((tool, target), [])
            if isinstance(findings, Exception):
                raise findings
            return {"findings": findings, "exitCode": 0,
                    "timedOut": False}
        self.c.cmd_tools = fake

    def test_room7_recursive_graph_budget_and_scope_distance(self):
        calls = []
        self._stub_tools({
            ("subfinder", "example.com"): [
                {"host": "api.example.com"},
                {"host": "evil.other.test"}],
            ("httpx", "api.example.com"): [
                {"url": "https://api.example.com/login"}],
            ("katana", "https://api.example.com/login"): [
                {"url": "https://api.example.com/admin"},
                {"url": "https://api.example.com/logout"}],
            ("katana", "https://api.example.com/admin"): [
                {"url": "https://api.example.com/admin"}],  # loop
        }, calls)
        out = self.c.cmd_recon({
            "preset": "standard", "targets": ["example.com"],
            "scope": ["example.com"], "eventBudget": 100,
            "maxDepth": 4})
        values = [n["value"] for n in out["nodes"]]
        self.assertIn("api.example.com", values)
        self.assertIn("https://api.example.com/admin", values)
        depths = {n["value"]: n["depth"] for n in out["nodes"]}
        self.assertEqual(depths["example.com"], 0)
        self.assertEqual(depths["api.example.com"], 1)
        self.assertEqual(depths["https://api.example.com/login"], 2)
        self.assertEqual(depths["https://api.example.com/admin"], 3)
        pruned = {p["value"]: p["reason"] for p in out["pruned"]}
        self.assertEqual(pruned["evil.other.test"], "scopeDistance")
        self.assertEqual(
            pruned["https://api.example.com/logout"], "antiLogout")
        # Loop cut: katana ran on /admin exactly once.
        self.assertEqual(
            calls.count(("katana", "https://api.example.com/admin")), 1)
        # Distance-priced budget: api node is distance 1 -> cost 2.
        api_events = [e for e in out["events"]
                      if e["target"] == "api.example.com"]
        self.assertTrue(api_events)
        self.assertTrue(all(e["cost"] == 2 for e in api_events))
        self.assertEqual(out["spent"],
                         sum(e["cost"] for e in out["events"]
                             if not e.get("skipped")))
        # Hard budget cap.
        calls.clear()
        capped = self.c.cmd_recon({
            "preset": "standard", "targets": ["example.com"],
            "scope": ["example.com"], "eventBudget": 2,
            "maxDepth": 4})
        self.assertLessEqual(capped["spent"], 2)
        self.assertTrue(capped["budgetExhausted"])

    def test_room7_failing_profile_auto_disabled_and_persisted(self):
        calls = []
        self._stub_tools({
            ("subfinder", "a.example"): ValueError("boom"),
            ("subfinder", "b.example"): ValueError("boom"),
            ("subfinder", "c.example"): ValueError("boom"),
        }, calls)
        out = self.c.cmd_recon({
            "preset": "light",
            "targets": ["a.example", "b.example", "c.example"],
            "eventBudget": 100, "failureThreshold": 2})
        self.assertEqual(out["newlyDisabledProfiles"], ["subfinder"])
        self.assertEqual(
            calls.count(("subfinder", "c.example")), 0,
            "third seed must skip the auto-disabled profile")
        skipped = [e for e in out["events"] if e.get("skipped")]
        self.assertTrue(any(e["tool"] == "subfinder" for e in skipped))
        # Persisted: next run starts with it disabled...
        calls.clear()
        out2 = self.c.cmd_recon({"preset": "light",
                                 "targets": ["a.example"],
                                 "eventBudget": 10})
        self.assertEqual(out2["disabledProfiles"], ["subfinder"])
        self.assertNotIn(("subfinder", "a.example"), calls)
        # ...until explicitly reset.
        out3 = self.c.cmd_recon({"preset": "light",
                                 "targets": ["a.example"],
                                 "eventBudget": 10,
                                 "resetDisabledProfiles": True})
        self.assertEqual(out3["disabledProfiles"], [])
        self.assertIn(("subfinder", "a.example"), calls)

    def test_room7_scope_distance_values(self):
        d = _mod.scope_distance
        self.assertEqual(d("https://app.example.com/x",
                           ["app.example.com"]), 0)
        self.assertEqual(d("https://api.example.com/x",
                           ["example.com"]), 1)
        self.assertEqual(d("https://other.example.com/x",
                           ["app.example.com"]), 2)
        self.assertEqual(d("https://unrelated.test/x",
                           ["app.example.com"]), 3)
        self.assertEqual(d("https://anything.test/x"), 0)

    # -- Room 12a ---------------------------------------------------
    def test_room12a_local_listener_correlation_and_stop(self):
        import urllib.request
        listen = self.c.cmd_oast({"action": "listen", "port": 0,
                                  "ttlSec": 60})
        self.assertEqual(listen["mode"], "local-listener")
        self.assertGreater(listen["port"], 0)
        try:
            reg = self.c.cmd_oast({
                "action": "register",
                "target": "https://allowed.example/fetch",
                "scope": ["allowed.example"], "probeId": "ssrf-9"})
            url = reg["probe"]["payloads"]["httpLocal"]
            with urllib.request.urlopen(url + "x?y=1", timeout=5) as r:
                self.assertEqual(r.status, 200)
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/unknownlabel/" % listen["port"],
                    timeout=5) as r:
                self.assertEqual(r.status, 200)
            hits = self.c.cmd_oast({"action": "hits"})
            self.assertEqual(len(hits["hits"]), 2)
            self.assertEqual(len(hits["correlated"]), 1)
            hit = hits["correlated"][0]
            self.assertEqual(hit["probe"]["probeId"], "ssrf-9")
            self.assertEqual(hit["reconSeed"]["target"],
                             "allowed.example")
            self.assertEqual(hit["reconSeed"]["scopeDistance"], 0)
        finally:
            stopped = self.c.cmd_oast({"action": "stop"})
        self.assertTrue(stopped["stopped"])
        self.assertEqual(len(stopped["correlated"]), 1)
        after = self.c.cmd_oast({"action": "hits"})
        self.assertFalse(after["listenerRunning"])

    def test_room12a_bind_conflict_falls_back_to_interactsh(self):
        import socket
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            out = self.c.cmd_oast({"action": "listen", "port": port,
                                   "domain": "oast.example"})
            self.assertEqual(out["mode"], "interactsh-fallback")
            self.assertIn("listenerError", out)
            self.assertIn("probe", out)
            self.assertIn("interactsh", out)
            with self.assertRaises(ValueError):
                self.c.cmd_oast({"action": "listen", "port": port,
                                 "fallback": "none"})
        finally:
            blocker.close()

    def test_invention_oast_tripwire_fires_bounded_recon_once(self):
        import time as _time
        import urllib.request
        recon_calls = []
        self.c.cmd_recon = lambda params, cid=None: (
            recon_calls.append(params) or
            {"spent": 3, "findingCount": 1, "disabledProfiles": []})
        self.c.cmd_oast({"action": "listen", "port": 0, "ttlSec": 60})
        try:
            reg = self.c.cmd_oast({
                "action": "register",
                "target": "https://allowed.example/fetch",
                "scope": ["allowed.example"], "autoRecon": True,
                "onHit": {"eventBudget": 99999}})
            url = reg["probe"]["payloads"]["httpLocal"]
            urllib.request.urlopen(url, timeout=5).read()
            urllib.request.urlopen(url, timeout=5).read()
            deadline = _time.time() + 3
            runs = []
            while _time.time() < deadline:
                runs = self.c.cmd_oast(
                    {"action": "hits"})["tripwireRuns"]
                if runs:
                    break
                _time.sleep(0.05)
            self.assertEqual(len(runs), 1)
            self.assertTrue(runs[0]["ok"])
            self.assertEqual(len(recon_calls), 1)
            # Budget hard-capped despite the greedy onHit config.
            self.assertLessEqual(recon_calls[0]["eventBudget"], 200)
        finally:
            self.c.cmd_oast({"action": "stop"})

    # -- Room 12b ---------------------------------------------------
    def test_room12b_hpack_status_decode(self):
        self.assertEqual(_mod._hpack_decode_status(b"\x88"), 200)
        self.assertEqual(_mod._hpack_decode_status(b"\x8d"), 404)
        literal = b"\x08\x03" + b"409"  # :status literal, raw value
        self.assertEqual(_mod._hpack_decode_status(literal), 409)
        self.assertIsNone(_mod._hpack_decode_status(b"\x82"))

    def test_room12b_h2_single_packet_against_fake_h2_server(self):
        import socket
        import threading
        seen = {}

        def read_frames(conn, buf, want):
            want_type, want_count = want
            frames = []
            while len([f for f in frames
                       if f[0] == want_type]) < want_count:
                if len(buf) >= 9:
                    length = int.from_bytes(buf[:3], "big")
                    if len(buf) >= 9 + length:
                        frames.append((buf[3], buf[4],
                                       int.from_bytes(buf[5:9], "big"),
                                       buf[9:9 + length]))
                        buf = buf[9 + length:]
                        continue
                chunk = conn.recv(65536)
                if not chunk:
                    raise ConnectionError("closed")
                buf += chunk
            return frames, buf

        def serve(listener):
            conn, _ = listener.accept()
            with conn:
                preface = b""
                while len(preface) < 24:
                    preface += conn.recv(65536)
                assert preface.startswith(b"PRI * HTTP/2.0")
                buf = preface[24:]
                _f, buf = read_frames(conn, buf, (0x4, 1))
                settings = (0x3).to_bytes(2, "big") + \
                    (100).to_bytes(4, "big")
                conn.sendall(_mod._h2_frame(0x4, 0, 0, settings))
                frames, buf = read_frames(conn, buf, (0x1, 6))
                headers = [f for f in frames if f[0] == 0x1]
                seen["headers"] = headers
                seen["end_stream_withheld"] = all(
                    not f[1] & 0x1 for f in headers)
                # Release: first recv after HEADERS should carry
                # every DATA frame (single write on loopback).
                chunk = buf if buf else conn.recv(65536)
                seen["release_chunk"] = chunk
                data_frames, _ = read_frames(
                    conn, chunk, (0x0, 6))
                seen["data"] = [f for f in data_frames if f[0] == 0x0]
                out = b""
                for i, f in enumerate(headers):
                    status = b"\x88" if i == 0 else b"\x8d"
                    out += _mod._h2_frame(0x1, 0x5, f[2], status)
                conn.sendall(out)

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        thread = threading.Thread(target=serve, args=(listener,),
                                  daemon=True)
        thread.start()
        try:
            result = self.c.cmd_race({
                "url": "http://127.0.0.1:%d/redeem" % port,
                "scope": ["127.0.0.1"], "count": 6, "mode": "h2", "timeout": 5,
                "body": "code=1"})
        finally:
            listener.close()
            thread.join(timeout=5)
        self.assertTrue(result["singlePacket"], result)
        self.assertTrue(result["singleWrite"])
        self.assertEqual(result["transport"], "http/2")
        self.assertEqual(result["statuses"], {"200": 1, "404": 5})
        self.assertTrue(seen["end_stream_withheld"])
        self.assertEqual(len(seen["data"]), 6)
        self.assertTrue(all(f[1] & 0x1 for f in seen["data"]))
        self.assertTrue(all(f[3] == b"code=1" for f in seen["data"]))
        # All six DATA frames arrived in the first release chunk.
        self.assertGreaterEqual(len(seen["release_chunk"]),
                                6 * (9 + 6))
        self.assertEqual(result["verdict"]["label"],
                         "single-success-no-state-proof")

    def test_room12b_h2_failure_falls_back_honestly(self):
        # Plain HTTP/1.1 server + explicit h2 mode: attempt fails,
        # barrier burst runs, singlePacket stays false.
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                 Handler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        try:
            result = self.c.cmd_race({
                "url": "http://127.0.0.1:%d/redeem" % port,
                "scope": ["127.0.0.1"], "count": 4, "mode": "h2"})
        finally:
            server.shutdown(); server.server_close()
        self.assertFalse(result["singlePacket"])
        self.assertTrue(result["h2Attempt"]["attempted"])
        self.assertFalse(result["h2Attempt"]["ok"])
        self.assertEqual(result["statuses"].get("200"), 4)
        self.assertEqual(result["verdict"]["label"],
                         "multiple-success-no-state-proof")



class UltimateProfilesDownloadOtp(unittest.TestCase):
    """companion_profile / companion_download / companion_otp_sms."""

    def _companion(self, tmp, extra=None):
        config = {"fences": [tmp], "profiles": {"dev": [[PY]]},
                  "_configDir": tmp, "toolUpdateCheck": False,
                  "auditLog": os.path.join(tmp, "audit.jsonl")}
        config.update(extra or {})
        return Companion(config)

    def _fake_browser(self, tmp):
        path = os.path.join(tmp, "fake-browser")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!%s\nimport time\ntime.sleep(30)\n" % PY)
        os.chmod(path, 0o755)
        return path

    def test_profile_dry_run_isolated_dirs_and_extension_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext = os.path.join(tmp, "ext")
            os.makedirs(ext)
            comp = self._companion(tmp, {"browserProfiles": {
                "browserPath": self._fake_browser(tmp),
                "extensionPath": ext}})
            a = comp.cmd_profile({"action": "launch", "profile": "a",
                                  "dryRun": True,
                                  "url": "https://example.com/"})
            b = comp.cmd_profile({"action": "launch",
                                  "profile": "profile-b",
                                  "dryRun": True})
            self.assertTrue(a["ok"] and not a["launched"])
            self.assertNotEqual(a["userDataDir"], b["userDataDir"])
            self.assertTrue(a["userDataDir"].endswith("profile-a"))
            self.assertTrue(b["userDataDir"].endswith("profile-b"))
            self.assertIn("--user-data-dir=" + a["userDataDir"],
                          a["argv"])
            self.assertIn("--load-extension=" + os.path.realpath(ext),
                          a["argv"])
            self.assertTrue(a["extensionLoaded"])
            # Dry run creates nothing.
            self.assertFalse(os.path.exists(a["userDataDir"]))
            listed = comp.dispatch({"type": "companion_profile",
                                    "params": {"action": "list"}})
            self.assertEqual([p["profile"] for p in listed["profiles"]],
                             ["profile-a", "profile-b"])
            self.assertTrue(listed["browserFound"])

    def test_profile_honest_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp, {"browserProfiles": {
                "browserPath": os.path.join(tmp, "no-such-browser")}})
            dry = comp.cmd_profile({"action": "launch", "profile": "a",
                                    "dryRun": True})
            self.assertFalse(dry["ok"])
            self.assertIn("browser not found", dry["error"])
            with self.assertRaises(ValueError):
                comp.cmd_profile({"action": "launch", "profile": "a"})
            listed = comp.cmd_profile({"action": "list"})
            self.assertFalse(listed["browserFound"])
            self.assertIn("browser not found", listed["browserError"])
            with self.assertRaises(ValueError):
                comp.cmd_profile({"action": "launch",
                                  "profile": "../escape",
                                  "dryRun": True})
            with self.assertRaises(ValueError):
                comp.cmd_profile({"action": "launch", "profile": "a",
                                  "dryRun": True,
                                  "url": "https://user:pw@example.com/"})
            missing_ext = self._companion(tmp, {"browserProfiles": {
                "browserPath": self._fake_browser(tmp),
                "extensionPath": os.path.join(tmp, "no-ext")}})
            dry = missing_ext.cmd_profile(
                {"action": "launch", "profile": "b", "dryRun": True})
            self.assertFalse(dry["ok"])
            self.assertIn("extensionPath", dry["error"])

    @unittest.skipUnless(os.name != "nt", "fake browser is a POSIX script")
    def test_profile_launch_already_running_and_stop(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp, {"browserProfiles": {
                "browserPath": self._fake_browser(tmp)}})
            launched = comp.cmd_profile({"action": "launch",
                                         "profile": "a"})
            try:
                self.assertTrue(launched["launched"])
                self.assertTrue(os.path.isdir(launched["userDataDir"]))
                again = comp.cmd_profile({"action": "launch",
                                          "profile": "profile-a"})
                self.assertTrue(again["alreadyRunning"])
                self.assertEqual(again["pid"], launched["pid"])
                status = comp.cmd_profile({"action": "status",
                                           "profile": "a"})
                self.assertTrue(status["running"])
                other = comp.cmd_profile({"action": "status",
                                          "profile": "b"})
                self.assertFalse(other["running"])
            finally:
                stopped = comp.cmd_profile({"action": "stop",
                                            "profile": "a"})
            self.assertTrue(stopped["stopped"])
            self.assertFalse(comp.cmd_profile(
                {"action": "status", "profile": "a"})["running"])
            self.assertFalse(comp.cmd_profile(
                {"action": "stop", "profile": "a"})["stopped"])

    def test_download_verify_whole_file_receipt_and_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp)
            data = b"wand-download-" * 200_000  # > companion_file cap
            path = os.path.join(tmp, "pkg.zip")
            with open(path, "wb") as fh:
                fh.write(data)
            digest = hashlib.sha256(data).hexdigest()
            receipt_path = os.path.join(tmp, "receipts", "pkg.json")
            out = comp.dispatch({"type": "companion_download",
                                 "params": {
                                     "action": "verify", "path": path,
                                     "expectedSha256": digest.upper(),
                                     "expectedBytes": len(data),
                                     "receiptPath": receipt_path}})
            self.assertTrue(out["ok"] and out["verified"])
            self.assertEqual(out["sha256"], digest)
            self.assertEqual(out["bytes"], len(data))
            self.assertEqual(out["receipt"]["sha256"], digest)
            with open(receipt_path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["sha256"], digest)
            bad = comp.cmd_download({"path": path,
                                     "expectedSha256": "0" * 64})
            self.assertFalse(bad["ok"])
            self.assertFalse(bad["match"])
            no_expected = comp.cmd_download({"path": path})
            self.assertTrue(no_expected["ok"])
            self.assertFalse(no_expected["verified"])
            self.assertIsNone(no_expected["match"])
            missing = comp.cmd_download(
                {"path": os.path.join(tmp, "gone.bin"),
                 "expectedSha256": digest})
            self.assertFalse(missing["ok"] or missing["exists"])
            with self.assertRaises(ValueError):
                comp.cmd_download({"path": "/etc/passwd"})
            with self.assertRaises(ValueError):
                comp.cmd_download({"path": path,
                                   "expectedSha256": "not-a-hash"})

    def _otp_server(self, responses):
        import http.server
        import threading
        state = {"calls": 0}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                idx = min(state["calls"], len(responses) - 1)
                state["calls"] += 1
                body = json.dumps(responses[idx]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                 Handler)
        threading.Thread(target=server.serve_forever,
                         daemon=True).start()
        url = "http://127.0.0.1:%d/latest?token=should-never-log" \
            % server.server_address[1]
        return server, url, state

    def test_otp_status_fresh_stale_and_reveal_rules(self):
        import time as _time
        with tempfile.TemporaryDirectory() as tmp:
            now = _time.time()
            server, url, _state = self._otp_server([
                {"text": "Your code is 482916", "received_at": now},
                {"text": "Your code is 482916",
                 "received_at": now - 3600},
                {"text": "Your code is 482916", "received_at": now},
            ])
            try:
                comp = self._companion(tmp, {"smsOtp": {"url": url}})
                fresh = comp.cmd_otp_sms({"action": "status"})
                self.assertTrue(fresh["fresh"])
                self.assertEqual(fresh["codeLength"], 6)
                self.assertNotIn("code", fresh)  # reveal defaults off
                stale = comp.cmd_otp_sms({"action": "status",
                                          "reveal": True})
                self.assertFalse(stale["fresh"])
                self.assertNotIn("code", stale)  # never reveal stale
                stringy = comp.cmd_otp_sms({"action": "status",
                                            "reveal": "true"})
                self.assertTrue(stringy["fresh"])
                self.assertNotIn("code", stringy)  # JSON true only
            finally:
                server.shutdown(); server.server_close()
            with open(os.path.join(tmp, "audit.jsonl"),
                      encoding="utf-8") as fh:
                audit = fh.read()
            self.assertNotIn("482916", audit)
            self.assertNotIn("should-never-log", audit)
            self.assertNotIn(url, audit)

    def test_otp_wait_baseline_then_fresh_reveal(self):
        import time as _time
        with tempfile.TemporaryDirectory() as tmp:
            now = _time.time()
            server, url, state = self._otp_server([
                {"text": "code 111111", "received_at": now - 60},
                {"text": "code 111111", "received_at": now - 60},
                {"text": "Your verification code is 654321",
                 "received_at": now},
            ])
            try:
                comp = self._companion(tmp, {"smsOtp": {"url": url}})
                out = comp.dispatch({"type": "companion_otp_sms",
                                     "params": {
                                         "action": "wait",
                                         "timeoutSec": 10,
                                         "pollIntervalSec": 0.1,
                                         "reveal": True}})
                self.assertTrue(out["fresh"])
                self.assertEqual(out["code"], "654321")
                self.assertEqual(out["codeLength"], 6)
                self.assertGreaterEqual(state["calls"], 3)
            finally:
                server.shutdown(); server.server_close()
            with open(os.path.join(tmp, "audit.jsonl"),
                      encoding="utf-8") as fh:
                audit = fh.read()
            self.assertNotIn("654321", audit)
            self.assertNotIn("111111", audit)

    def test_otp_wait_timeout_and_config_only_url(self):
        import time as _time
        with tempfile.TemporaryDirectory() as tmp:
            now = _time.time()
            server, url, _state = self._otp_server([
                {"text": "code 222222", "received_at": now - 60}])
            try:
                comp = self._companion(tmp, {"smsOtp": {"url": url}})
                out = comp.cmd_otp_sms({"action": "wait", "since": now,
                                        "timeoutSec": 1,
                                        "pollIntervalSec": 0.1,
                                        "reveal": True})
                self.assertTrue(out["timedOut"])
                self.assertFalse(out["fresh"])
                self.assertNotIn("code", out)
            finally:
                server.shutdown(); server.server_close()
            unconfigured = self._companion(tmp)
            # A wire-supplied URL must not become the endpoint.
            with self.assertRaises(ValueError):
                unconfigured.cmd_otp_sms(
                    {"action": "status", "url": url})
            self.assertEqual(
                _mod.classify_command(
                    {"type": "companion_otp_sms",
                     "params": {"action": "wait"}}), "long")
            self.assertEqual(
                _mod.classify_command(
                    {"type": "companion_otp_sms",
                     "params": {"action": "status"}}), "short")

    def test_otp_pure_parsing(self):
        self.assertEqual(
            _mod.extract_otp_code("OTP: 998877 valid 5 min"), "998877")
        self.assertEqual(
            _mod.extract_otp_code("call 1234, code 654321"), "654321")
        self.assertIsNone(_mod.extract_otp_code("no digits here"))
        self.assertEqual(_mod.parse_received_at(1_700_000_000),
                         1_700_000_000.0)
        self.assertEqual(_mod.parse_received_at(1_700_000_000_000),
                         1_700_000_000.0)
        self.assertIsNotNone(
            _mod.parse_received_at("2026-12-14T06:00:00Z"))
        self.assertIsNone(_mod.parse_received_at("whenever"))
        nested = _mod.normalize_otp_payload(
            {"messages": [{"text": "old 111111", "received_at": 10},
                          {"text": "new 222222", "received_at": 20}]})
        self.assertEqual(nested["receivedAt"], 20.0)
        self.assertIn("222222", nested["text"])


class ToolUpdateCron(unittest.TestCase):
    """Built-in daily tool-update scan registered by companion."""

    def _companion(self, tmp, extra=None):
        config = {"fences": [tmp], "profiles": {"dev": [[PY]]},
                  "_configDir": tmp}
        config.update(extra or {})
        return Companion(config)

    def test_daily_entry_registered_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp)
            entries = [e for e in comp.cron_entries
                       if e.get("kind") == "tool-update"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["intervalSec"], 86400)
            self.assertTrue(entries[0]["enabled"])
            # Persisted so the Monitor can show the scheduled job.
            saved = json.load(open(os.path.join(
                tmp, "inspecto-cron.json"), encoding="utf-8"))
            self.assertTrue(any(e.get("kind") == "tool-update"
                                for e in saved))

    def test_scan_disabled_by_config_registers_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp, {"toolUpdateCheck": False})
            self.assertEqual([e for e in comp.cron_entries
                              if e.get("kind") == "tool-update"], [])

    def test_cron_tick_runs_update_and_records_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            comp = self._companion(tmp, {"toolAutoUpdate": True})
            comp._run_tool_update = lambda: {
                "exitCode": 0, "summary": "auto-updated nuclei",
                "outdated": ["nuclei"], "updated": ["nuclei"],
                "failed": []}
            ran = comp.cmd_cron({"action": "run_due"})["ran"]
            self.assertEqual(ran, ["wand-tool-update"])
            entry = next(e for e in comp.cron_entries
                         if e.get("kind") == "tool-update")
            self.assertTrue(entry["lastResult"]["ok"])
            self.assertEqual(entry["lastResult"]["updated"],
                             ["nuclei"])
            # Not due again until tomorrow.
            self.assertEqual(
                comp.cmd_cron({"action": "run_due"})["ran"], [])



class HiddenWindowsAndSingleInstance(unittest.TestCase):
    """Danny 2026-12-15: too many windows, looks hacked; duplicates."""

    def test_hidden_kwargs_simulated_windows(self):
        companion = _mod
        kwargs = companion.hidden_process_kwargs(os_name="nt")
        self.assertEqual(kwargs["creationflags"] & 0x08000000,
                         0x08000000)  # CREATE_NO_WINDOW
        self.assertEqual(kwargs["startupinfo"].wShowWindow, 0)
        self.assertEqual(companion.hidden_process_kwargs(
            os_name="posix"), {})

    def test_single_instance_lock_second_copy_refused(self):
        companion = _mod
        with tempfile.TemporaryDirectory() as folder:
            lock = os.path.join(folder, "wand.lock")
            first = companion.acquire_single_instance(
                lock, {"pid": 111})
            self.assertIsNotNone(first)
            try:
                self.assertIsNone(
                    companion.acquire_single_instance(lock))
                self.assertEqual(
                    companion.read_lock_payload(lock)["pid"], 111)
            finally:
                first.close()
            again = companion.acquire_single_instance(lock)
            self.assertIsNotNone(again)
            again.close()

    def test_status_file_roundtrip_no_token(self):
        companion = _mod
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "status.json")
            companion.write_status_file(path, {
                "pid": 1, "instance": "companion-main",
                "lastBeatOk": False, "lastError": "401"})
            data = companion.read_status_file(path)
            self.assertEqual(data["lastError"], "401")
            self.assertNotIn("token", str(data).lower())



class TokenResolutionAndStartupReceipt(unittest.TestCase):
    """Danny 2026-12-15: pasted a new token, CONNECT, still stale.
    Task Scheduler can launch with a pre-setx environment block;
    the companion must read the saved user env live, and every
    early death must leave a startup receipt (pythonw = no console).
    """

    def test_env_token_wins(self):
        self.assertEqual(_mod.resolve_token(
            {"INSPECTO_TOKEN": " env-tok "},
            registry_reader=lambda: "reg-tok", os_name="nt"), "env-tok")

    def test_registry_fallback_when_task_env_stale(self):
        self.assertEqual(_mod.resolve_token(
            {}, registry_reader=lambda: "reg-tok", os_name="nt"),
            "reg-tok")
        self.assertEqual(_mod.resolve_token(
            {"INSPECTO_TOKEN": "  "},
            registry_reader=lambda: "reg-tok", os_name="nt"), "reg-tok")

    def test_no_registry_off_windows_or_on_error(self):
        self.assertEqual(_mod.resolve_token(
            {}, registry_reader=lambda: "reg-tok", os_name="posix"), "")
        def boom():
            raise OSError("no key")
        self.assertEqual(_mod.resolve_token(
            {}, registry_reader=boom, os_name="nt"), "")

    def test_missing_token_leaves_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"relay": "https://relay.example/bridge",
                           "instance": "companion-main"}, fh)
            old = os.environ.pop("INSPECTO_TOKEN", None)
            try:
                rc = _mod.main(["inspecto_companion.py", cfg])
            finally:
                if old is not None:
                    os.environ["INSPECTO_TOKEN"] = old
            self.assertEqual(rc, 2)
            receipt = _mod.read_status_file(
                _mod.companion_status_path(cfg))
            self.assertIn("INSPECTO_TOKEN", receipt["lastError"])
            self.assertEqual(receipt["instance"], "companion-main")
            self.assertFalse(receipt["lastBeatOk"])

    def test_bad_config_leaves_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(_mod.main(["inspecto_companion.py", cfg]), 2)
            receipt = _mod.read_status_file(
                _mod.companion_status_path(cfg))
            self.assertIn("config load failed", receipt["lastError"])

    def test_empty_relay_leaves_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"relay": "", "instance": "companion-main"}, fh)
            old = os.environ.get("INSPECTO_TOKEN")
            os.environ["INSPECTO_TOKEN"] = "tok-for-test"
            try:
                rc = _mod.main(["inspecto_companion.py", cfg])
            finally:
                if old is None:
                    os.environ.pop("INSPECTO_TOKEN", None)
                else:
                    os.environ["INSPECTO_TOKEN"] = old
            self.assertEqual(rc, 2)
            receipt = _mod.read_status_file(
                _mod.companion_status_path(cfg))
            self.assertIn("relay URL is empty", receipt["lastError"])
            self.assertNotIn("tok-for-test", json.dumps(receipt))


class EmergencyStopTests(unittest.TestCase):
    """Danny 2026-12-15: Emergency stop is a one-shot event (stop
    current work, ready immediately, no latch). There is no lock
    latch at all; a legacy INSPECTO-KILL file is ignored/deleted."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.registry = _mod.ProcessRegistry()
        self.c = Companion({
            "fences": [self.tmp],
            "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp,
            "toolUpdateCheck": False,
        }, process_registry=self.registry)

    def _sleep_exec_async(self, seconds=30):
        import threading
        outcome = {}

        def run():
            try:
                outcome["result"] = self.c.cmd_exec({
                    "profile": "dev",
                    "argv": [PY, "-c",
                             "import time; time.sleep(%d)" % seconds]})
            except Exception as exc:
                outcome["error"] = str(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = __import__("time").time() + 10
        while self.registry.active_count() < 1:
            if __import__("time").time() > deadline:
                self.fail("sleep subprocess never registered")
            __import__("time").sleep(0.02)
        return thread, outcome

    def test_one_shot_stops_running_no_latch_then_exec_allowed(self):
        thread, outcome = self._sleep_exec_async()
        stopped = self.c.emergency_stop()
        self.assertGreaterEqual(stopped["stoppedProcesses"], 1)
        self.assertFalse(stopped["locked"])
        # No latch created - nothing to turn back off.
        self.assertFalse(os.path.exists(
            os.path.join(self.tmp, "INSPECTO-KILL")))
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIn("emergency stop", outcome.get("error", ""))
        # Subsequent exec runs normally.
        res = self.c.cmd_exec({"profile": "dev", "argv": [
            PY, "-c", "print('ready-again')"]})
        self.assertEqual(res["exitCode"], 0)
        self.assertIn("ready-again", res["stdout"])

    def test_emergency_stop_nothing_running_is_ready(self):
        stopped = self.c.emergency_stop()
        self.assertEqual(stopped["stoppedProcesses"], 0)
        self.assertFalse(self.c.locked())
        res = self.c.cmd_exec({"profile": "dev",
                               "argv": [PY, "-c", "pass"]})
        self.assertEqual(res["exitCode"], 0)

    @unittest.skipIf(os.name == "nt", "POSIX process-group check")
    def test_emergency_stop_terminates_process_tree(self):
        import threading
        import time
        pid_file = os.path.join(self.tmp, "grandchild.pid")
        script = (
            "import subprocess, sys, time;"
            "p = subprocess.Popen([sys.executable, '-c',"
            " 'import time; time.sleep(30)']);"
            "open(%r, 'w').write(str(p.pid));"
            "time.sleep(30)" % pid_file)
        outcome = {}

        def run():
            try:
                self.c.cmd_exec({"profile": "dev",
                                 "argv": [PY, "-c", script]})
            except Exception as exc:
                outcome["error"] = str(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = time.time() + 10
        while not os.path.exists(pid_file):
            if time.time() > deadline:
                self.fail("grandchild never started")
            time.sleep(0.02)
        with open(pid_file) as fh:
            grandchild_pid = int(fh.read())
        self.c.emergency_stop()
        thread.join(timeout=10)
        self.assertIn("emergency stop", outcome.get("error", ""))
        deadline = time.time() + 5
        while True:
            try:
                os.kill(grandchild_pid, 0)
            except OSError:
                break
            if time.time() > deadline:
                self.fail("grandchild survived emergency stop")
            time.sleep(0.05)

    def test_windows_tree_kill_is_hidden_taskkill(self):
        calls = []

        class FakeProc:
            pid = 4242

            def poll(self):
                return None

        orig_run = _mod.subprocess.run
        orig_name = _mod.os.name
        try:
            _mod.subprocess.run = lambda argv, **kw: calls.append(
                (argv, kw))
            _mod.os.name = "nt"
            self.assertTrue(
                _mod._signal_process_tree(FakeProc()))
        finally:
            _mod.subprocess.run = orig_run
            _mod.os.name = orig_name
        argv, kwargs = calls[0]
        self.assertEqual(argv, ["taskkill", "/PID", "4242",
                                "/T", "/F"])
        self.assertIn("creationflags", kwargs)  # hidden window

    def test_queued_cancelled_subsequent_allowed(self):
        import threading
        dispatcher = _mod.CommandDispatcher(self.c, 1, 1)
        self.c.dispatcher = dispatcher
        results = {}
        done = threading.Event()

        def on_result(cmd, ok, payload):
            results[cmd["id"]] = (ok, payload)
            if len(results) >= 2:
                done.set()

        try:
            dispatcher.submit(
                {"id": "running", "type": "companion_exec",
                 "params": {"profile": "dev", "argv": [
                     PY, "-c", "import time; time.sleep(30)"]}},
                on_result=on_result)
            deadline = __import__("time").time() + 10
            while self.registry.active_count() < 1:
                if __import__("time").time() > deadline:
                    self.fail("running job never registered")
                __import__("time").sleep(0.02)
            dispatcher.submit(
                {"id": "queued", "type": "companion_exec",
                 "params": {"profile": "dev",
                            "argv": [PY, "-c", "print('never')"]}},
                on_result=on_result)
            stopped = self.c.emergency_stop()
            self.assertGreaterEqual(stopped["queuedCancelled"], 1)
            self.assertTrue(done.wait(timeout=10))
            self.assertFalse(results["running"][0])
            self.assertIn("emergency stop", results["running"][1])
            self.assertFalse(results["queued"][0])
            self.assertIn("cancelled before execution",
                          results["queued"][1])
            self.assertFalse(os.path.exists(
                os.path.join(self.tmp, "INSPECTO-KILL")))
            # Work submitted after the stop runs normally.
            after = {}
            after_done = threading.Event()
            dispatcher.submit(
                {"id": "after", "type": "companion_exec",
                 "params": {"profile": "dev", "argv": [
                     PY, "-c", "print('after-stop')"]}},
                on_result=lambda cmd, ok, payload: (
                    after.update(ok=ok, payload=payload),
                    after_done.set()))
            self.assertTrue(after_done.wait(timeout=10))
            self.assertTrue(after["ok"])
            self.assertIn("after-stop", after["payload"]["stdout"])
        finally:
            dispatcher.stop()
            self.c.dispatcher = None

    def test_job_next_step_never_starts_after_stop(self):
        import threading
        import time
        marker = os.path.join(self.tmp, "step2-ran.txt")
        outcome = {}

        def run():
            try:
                outcome["result"] = self.c.cmd_job({
                    "profile": "dev", "continueOnError": True,
                    "steps": [
                        {"name": "sleep", "argv": [
                            PY, "-c",
                            "import time; time.sleep(30)"]},
                        {"name": "never", "argv": [
                            PY, "-c",
                            "open(%r, 'w').write('ran')" % marker]},
                    ]})
            except Exception as exc:
                outcome["error"] = str(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = time.time() + 10
        while self.registry.active_count() < 1:
            if time.time() > deadline:
                self.fail("job step never registered")
            time.sleep(0.02)
        self.c.emergency_stop()
        thread.join(timeout=10)
        self.assertIn("emergency stop", outcome.get("error", ""))
        self.assertFalse(os.path.exists(marker))

    def test_no_lock_latch_exists(self):
        # The latch API is gone, not just defaulted off.
        self.assertFalse(hasattr(self.c, "set_locked"))
        self.assertFalse(hasattr(self.c, "_require_unlocked"))
        legacy = os.path.join(self.tmp, "INSPECTO-KILL")
        with open(legacy, "w") as fh:
            fh.write("stop")
        self.assertFalse(self.c.locked())
        self.assertFalse(self.c.kill_switched())
        res = self.c.cmd_exec({"profile": "dev",
                               "argv": [PY, "-c", "pass"]})
        self.assertEqual(res["exitCode"], 0)
        stopped = self.c.emergency_stop()
        self.assertFalse(stopped["locked"])
        self.assertFalse(os.path.exists(legacy))

    def test_stop_request_ack_and_stale_request(self):
        import json as _json
        import time
        # Fresh request: acked, request consumed, no latch.
        with open(self.c.stop_request_path(), "w") as fh:
            _json.dump({"nonce": "n1", "requestedAt": time.time()}, fh)
        ack = self.c.poll_stop_request()
        self.assertEqual(ack["nonce"], "n1")
        self.assertFalse(ack["stale"])
        self.assertEqual(ack["stoppedProcesses"], 0)
        self.assertFalse(os.path.exists(self.c.stop_request_path()))
        self.assertFalse(os.path.exists(
            os.path.join(self.tmp, "INSPECTO-KILL")))
        with open(self.c.stop_ack_path()) as fh:
            self.assertEqual(_json.load(fh)["nonce"], "n1")
        # Stale request (predates this companion) must not kill
        # fresh work.
        thread, outcome = self._sleep_exec_async()
        with open(self.c.stop_request_path(), "w") as fh:
            _json.dump({"nonce": "old",
                        "requestedAt": self.c.started_at - 3600}, fh)
        ack = self.c.poll_stop_request()
        self.assertTrue(ack["stale"])
        self.assertEqual(self.registry.active_count(), 1)
        self.c.emergency_stop()
        thread.join(timeout=10)
        self.assertIn("emergency stop", outcome.get("error", ""))

    @unittest.skipIf(os.name == "nt", "shebang fake browser")
    def test_emergency_stop_stops_browser_profile(self):
        browser = os.path.join(self.tmp, "fake-browser")
        with open(browser, "w") as fh:
            fh.write("#!/usr/bin/env python3\n"
                     "import time\ntime.sleep(30)\n")
        os.chmod(browser, 0o755)
        companion = Companion({
            "fences": [self.tmp], "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp, "toolUpdateCheck": False,
            "browserProfiles": {"browserPath": browser},
        }, process_registry=self.registry)
        launched = companion.cmd_profile(
            {"action": "launch", "profile": "a"})
        self.assertTrue(launched["launched"])
        stopped = companion.emergency_stop()
        self.assertGreaterEqual(stopped["stoppedProcesses"], 1)
        self.assertGreaterEqual(stopped["browsersStopped"], 1)
        status = companion.cmd_profile(
            {"action": "status", "profile": "a"})
        self.assertFalse(status["running"])

    def test_recon_emergency_stop_aborts_and_refunds(self):
        def fake_tools(params, cid=None):
            raise _mod.EmergencyStoppedError(
                "emergency stop: cancelled by owner")

        self.c.cmd_tools = fake_tools
        out = self.c.cmd_recon({"preset": "light",
                                "targets": ["a.example"],
                                "eventBudget": 25})
        self.assertTrue(out["emergencyStopped"])
        self.assertEqual(out["spent"], 0)
        self.assertEqual(out["disabledProfiles"], [])
        self.assertFalse(out["killSwitched"])



class _FakeProc:
    def __init__(self, pid):
        self.pid = pid

    def poll(self):
        return None


class _GatewayHarness:
    """Fake machine for GatewayManager: ports come up when a
    gateway process spawns, go down when it is killed."""

    def __init__(self, tmp, config=None, bring_up=True):
        self.home = os.path.join(tmp, "home")
        self.work = os.path.join(tmp, "work")
        os.makedirs(os.path.join(self.home, "Downloads"))
        os.makedirs(self.work)
        self.ports_up = set()
        self.procs = []          # lister rows
        self.spawned = []        # (argv, kwargs)
        self.killed = []
        self.next_pid = 4100
        self.bring_up = bring_up
        self.now = [1000.0]
        self.downloads = []

        def popen(argv, **kwargs):
            self.next_pid += 1
            pid = self.next_pid
            self.spawned.append((list(argv), kwargs))
            name = os.path.basename(str(argv[0])).lower()
            self.procs.append({"pid": pid, "name": name,
                               "commandLine": " ".join(
                                   str(a) for a in argv)})
            if self.bring_up and (
                    "start-gateway" in " ".join(argv)
                    or "sing-box" in " ".join(argv)):
                self.ports_up.update(_mod.GATEWAY_PORTS)
            return _FakeProc(pid)

        def killer(pid):
            self.killed.append(pid)
            self.procs = [p for p in self.procs
                          if p["pid"] != pid]
            if not any("sing-box" in p["commandLine"]
                       or "start-gateway" in p["commandLine"]
                       for p in self.procs):
                self.ports_up.clear()
            return True

        def downloader(dest):
            os.makedirs(dest, exist_ok=True)
            path = os.path.join(dest, "sing-box.exe")
            with open(path, "w") as fh:
                fh.write("fake-sing-box")
            self.downloads.append(dest)
            return path

        def sleep(seconds):
            self.now[0] += seconds

        self.manager = _mod.GatewayManager(
            config or {}, fences=[self.work], home=self.home,
            popen=popen, lister=lambda: list(self.procs),
            killer=killer,
            port_probe=lambda port: port in self.ports_up,
            clash_probe=lambda port, secret="": {
                "ok": port in self.ports_up,
                "lane": "exit-vm" if port in self.ports_up
                else None, "now": "exit-vm", "type": "Selector"},
            exit_ip_probe=lambda port: "203.0.113.7"
            if port in self.ports_up else None,
            downloader=downloader, sleep=sleep,
            clock=lambda: self.now[0], os_name="nt")

    def make_package(self, folder, script=True, singbox=True,
                     config=True):
        os.makedirs(folder, exist_ok=True)
        if script:
            with open(os.path.join(folder, "start-gateway.ps1"),
                      "w") as fh:
                fh.write("# fake gateway starter\n")
        if singbox:
            with open(os.path.join(folder, "sing-box.exe"),
                      "w") as fh:
                fh.write("fake")
        if config:
            with open(os.path.join(folder, "config.json"),
                      "w") as fh:
                json.dump(_mod.generate_singbox_config(), fh)
        return folder


class ProxyGatewayTests(unittest.TestCase):
    """companion_proxy one-toggle: discovery, download, needsSetup,
    hidden start, health, off-only-ours. All fakes, no network."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_on_existing_package_in_downloads_then_off(self):
        h = _GatewayHarness(self.tmp)
        package = h.make_package(os.path.join(
            h.home, "Downloads", "inspecto-gateway"))
        # An unrelated process Wand must never kill.
        h.procs.append({"pid": 999, "name": "notepad.exe",
                        "commandLine": "notepad.exe notes.txt"})
        out = h.manager.on()
        self.assertTrue(out["ok"], out)
        self.assertTrue(out["running"])
        self.assertTrue(out["healthy"])
        self.assertEqual(out["mode"], "proxy")
        self.assertEqual(out["lane"], "exit-vm")
        self.assertTrue(out["laneOk"])
        self.assertEqual(out["exitIp"], "203.0.113.7")
        self.assertEqual(out["packageDir"], package)
        self.assertEqual(h.downloads, [])
        argv, kwargs = h.spawned[0]
        self.assertEqual(argv[0], "powershell")
        self.assertIn("Hidden", argv)
        self.assertTrue(any("start-gateway.ps1" in a
                            for a in argv))
        # No console window: CREATE_NO_WINDOW on the spawn.
        self.assertEqual(kwargs["creationflags"] & 0x08000000,
                         0x08000000)
        self.assertTrue(os.path.isfile(h.manager.pid_path))
        status = h.manager.status()
        self.assertTrue(status["running"])
        self.assertTrue(status["startedByWand"])
        off = h.manager.off()
        self.assertTrue(off["ok"], off)
        self.assertFalse(off["running"])
        self.assertEqual(off["mode"], "direct")
        self.assertEqual(off["stopped"], out["pids"])
        self.assertNotIn(999, h.killed)
        self.assertFalse(os.path.exists(h.manager.pid_path))
        self.assertFalse(h.manager.status()["running"])

    def test_on_needs_setup_names_exact_missing_piece(self):
        h = _GatewayHarness(self.tmp)
        out = h.manager.on()
        self.assertFalse(out["ok"])
        self.assertFalse(out["running"])
        self.assertTrue(out["needsSetup"])
        self.assertIn("gateway package", out["missing"][0])
        self.assertIn("sshHost", out["missing"][0])
        self.assertTrue(any("Downloads" in p
                            for p in out["searched"]))
        self.assertEqual(h.spawned, [])

    def test_on_downloads_singbox_when_only_binary_missing(self):
        h = _GatewayHarness(self.tmp)
        package = h.make_package(
            os.path.join(h.work, "gateway"), singbox=False)
        out = h.manager.on()
        self.assertTrue(out["ok"], out)
        self.assertEqual(h.downloads, [h.manager.state_dir])
        self.assertIn("singboxDownloadedTo", out)
        # Copied beside the start script that expects it there.
        self.assertTrue(os.path.isfile(
            os.path.join(package, "sing-box.exe")))

    def test_on_direct_ssh_tunnel_and_generated_config(self):
        config = {"gateway": {"sshHost": "vm.example",
                              "sshUser": "azureuser",
                              "sshKey": "~/.ssh/id_ed25519",
                              "sshPort": 22}}
        h = _GatewayHarness(self.tmp, config=config)
        out = h.manager.on()
        self.assertTrue(out["ok"], out)
        self.assertEqual(len(h.spawned), 2)
        ssh_argv = h.spawned[0][0]
        self.assertEqual(ssh_argv[0], "ssh")
        self.assertIn("127.0.0.1:18789", ssh_argv)
        self.assertIn("azureuser@vm.example", ssh_argv)
        singbox_argv = h.spawned[1][0]
        self.assertIn("run", singbox_argv)
        generated = out["configGenerated"]
        with open(generated) as fh:
            text = fh.read()
        self.assertNotIn("vm.example", text)  # no exit secrets
        info = _mod.parse_singbox_config(json.loads(text))
        self.assertIn("exit-vm", info["laneTags"])
        self.assertEqual(info["clashPort"], 19090)
        self.assertEqual(info["socksExitPort"], 18789)
        off = h.manager.off()
        self.assertEqual(sorted(off["stopped"]),
                         sorted(out["pids"]))

    def test_config_without_exit_route_needs_setup(self):
        h = _GatewayHarness(self.tmp)
        h.make_package(os.path.join(h.work, "gateway"),
                       script=False)
        out = h.manager.on()
        self.assertFalse(out["ok"])
        self.assertTrue(out["needsSetup"])
        self.assertIn("SSH exit", out["missing"][0])
        self.assertEqual(h.spawned, [])

    def test_off_leaves_external_gateway_untouched(self):
        h = _GatewayHarness(self.tmp)
        h.ports_up.update(_mod.GATEWAY_PORTS)  # started by hand
        out = h.manager.off()
        self.assertFalse(out["ok"])
        self.assertTrue(out["running"])
        self.assertIn("not started by Wand", out["note"])
        self.assertEqual(h.killed, [])

    def test_off_pid_reuse_guard(self):
        h = _GatewayHarness(self.tmp)
        h.manager._write_pids(
            [{"pid": 555, "kind": "sing-box"}], h.work)
        h.procs.append({"pid": 555, "name": "notepad.exe",
                        "commandLine": "notepad.exe"})
        out = h.manager.off()
        self.assertEqual(out["skipped"], [555])
        self.assertEqual(h.killed, [])

    def test_on_health_failure_stops_started_and_reports(self):
        h = _GatewayHarness(self.tmp, bring_up=False)
        h.make_package(os.path.join(h.work, "gateway"))
        out = h.manager.on(timeout_sec=2)
        self.assertFalse(out["ok"])
        self.assertFalse(out["running"])
        self.assertIn("did not become healthy", out["error"])
        self.assertTrue(h.killed, "started pid not cleaned up")
        self.assertFalse(os.path.exists(h.manager.pid_path))

    def test_on_installs_gateway_zip_from_downloads(self):
        import zipfile
        h = _GatewayHarness(self.tmp)
        zip_path = os.path.join(h.home, "Downloads",
                                "inspecto-gateway.zip")
        with zipfile.ZipFile(zip_path, "w") as archive:
            archive.writestr("start-gateway.ps1", "# fake\n")
            archive.writestr("sing-box.exe", "fake")
            archive.writestr(
                "config.json",
                json.dumps(_mod.generate_singbox_config()))
            archive.writestr("../escape.txt", "nope")
        out = h.manager.on()
        self.assertTrue(out["ok"], out)
        self.assertEqual(out["installedFrom"], zip_path)
        self.assertFalse(os.path.exists(
            os.path.join(h.home, ".inspecto-wand",
                         "escape.txt")))

    def test_dispatch_and_wire_cannot_supply_exit(self):
        companion = Companion({
            "fences": [self.tmp], "profiles": {"dev": [[PY]]},
            "_configDir": self.tmp, "toolUpdateCheck": False})
        h = _GatewayHarness(self.tmp)
        companion._gateway = h.manager
        out = companion.dispatch({
            "type": "companion_proxy", "id": "p1",
            "params": {"action": "status"}})
        self.assertEqual(out["mode"], "direct")
        # Wire-supplied ssh/gatewayDir are ignored: no local exit
        # configured, so ON is needsSetup, never a wire-chosen exit.
        out = companion.cmd_proxy({
            "action": "on", "sshHost": "evil.example",
            "sshUser": "root", "gatewayDir": "/etc"})
        self.assertTrue(out["needsSetup"])
        self.assertEqual(h.spawned, [])
        self.assertEqual(_mod.classify_command(
            {"type": "companion_proxy",
             "params": {"action": "on"}}), "long")
        self.assertEqual(_mod.classify_command(
            {"type": "companion_proxy",
             "params": {"action": "status"}}), "short")
        with self.assertRaises(ValueError):
            companion.cmd_proxy({"action": "explode"})


class OldCompanionProcessTests(unittest.TestCase):
    """CONNECT replacement primitives: any-path old companions are
    found and terminated; the GUI and bystanders are not."""

    def test_is_companion_process_table(self):
        cases = [
            ({"pid": 1, "name": "pythonw.exe", "commandLine":
              r"C:\old\pythonw.exe C:\old\inspecto_companion.py "
              r"C:\Users\d\.inspecto-companion.json"}, True),
            ({"pid": 2, "name": "InspectoWand.exe", "commandLine":
              r"C:\old\InspectoWand.exe --companion "
              r"C:\Users\d\.inspecto-companion.json"}, True),
            ({"pid": 3, "name": "pythonw.exe", "commandLine":
              r"pythonw.exe C:\wand\inspecto_setup.pyw --monitor"},
             False),
            ({"pid": 4, "name": "grep", "commandLine":
              "grep -rn inspecto_companion.py ."}, False),
            ({"pid": 5, "name": "python.exe", "commandLine":
              "python.exe -m pytest tests/test_companion.py"},
             False),
            ({"pid": 6, "name": "powershell.exe", "commandLine":
              "powershell -File install-windows.ps1"}, False),
        ]
        for proc, expected in cases:
            self.assertEqual(_mod.is_companion_process(proc),
                             expected, proc)

    def test_terminate_all_old_companions_verified(self):
        procs = [
            {"pid": 101, "name": "pythonw.exe", "commandLine":
             r"pythonw.exe D:\old\inspecto_companion.py cfg"},
            {"pid": 102, "name": "InspectoWand.exe",
             "commandLine": r"E:\older\InspectoWand.exe "
                            r"--companion cfg"},
            {"pid": 103, "name": "pythonw.exe", "commandLine":
             r"pythonw.exe C:\wand\inspecto_setup.pyw"},
        ]
        killed = []

        def killer(pid):
            killed.append(pid)
            procs[:] = [p for p in procs if p["pid"] != pid]
            return True

        out = _mod.terminate_companion_processes(
            lister=lambda: list(procs), killer=killer,
            sleep=lambda s: None)
        self.assertEqual(sorted(out["killed"]), [101, 102])
        self.assertEqual(out["survivors"], [])
        self.assertTrue(out["verified"])
        self.assertEqual([p["pid"] for p in procs], [103])

    def test_terminate_survivors_reported(self):
        procs = [{"pid": 201, "name": "pythonw.exe",
                  "commandLine":
                  r"pythonw.exe D:\old\inspecto_companion.py cfg"}]
        out = _mod.terminate_companion_processes(
            lister=lambda: list(procs),
            killer=lambda pid: False, sleep=lambda s: None)
        self.assertEqual([p["pid"] for p in out["survivors"]],
                         [201])
        self.assertFalse(out["verified"])

    def test_main_deletes_legacy_lock_even_on_bad_config(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            with open(cfg, "w") as fh:
                fh.write("{not json")
            legacy = os.path.join(folder, "INSPECTO-KILL")
            with open(legacy, "w") as fh:
                fh.write("stop")
            rc = _mod.main(["inspecto_companion.py", cfg])
            self.assertEqual(rc, 2)
            self.assertFalse(os.path.exists(legacy))



    def test_pdcp_status_refresh_and_missing_key_guard(self):
        old = os.environ.pop("PDCP_API_KEY", None)
        try:
            with tempfile.TemporaryDirectory() as home:
                status = _mod.pdcp_key_status(
                    env={}, registry_reader=lambda: "", home=home)
                self.assertFalse(status["pdcpConfigured"])
                self.assertIn("Get free key",
                              status["pdcpOnboarding"])
                env = {}
                self.assertTrue(_mod.refresh_pdcp_api_key(
                    env=env, registry_reader=lambda: "saved-key",
                    home=home))
                self.assertEqual(env["PDCP_API_KEY"], "saved-key")
            with tempfile.TemporaryDirectory() as fence:
                companion = Companion({"fences": [fence],
                                       "profiles": {},
                                       "_configDir": fence,
                                       "toolUpdateCheck": False})
                out = companion.cmd_tools({
                    "action": "run", "tool": "asnmap",
                    "targets": ["example.com"]})
            self.assertFalse(out["pdcpConfigured"])
            self.assertIn("Get free key", out["error"])
            self.assertEqual(out["findingCount"], 0)
            self.assertIn("-auth=false",
                          _mod.TOOL_PROFILES["asnmap"]["argv"](
                              ["example.com"], 5))
            findings = _mod.parse_tool_output(
                "asnmap",
                '{"input":"google.com","as_number":"AS15169",'
                '"as_name":"google","as_country":"US",'
                '"as_range":["8.8.8.0/24"]}\n')
            self.assertEqual(findings[0]["asNumber"], "AS15169")
            self.assertEqual(findings[0]["asRange"], ["8.8.8.0/24"])
        finally:
            if old is not None:
                os.environ["PDCP_API_KEY"] = old

if __name__ == "__main__":
    unittest.main(verbosity=2)



def test_fullscale_tool_profile_fixes():
    import inspecto_companion as ic
    assert "-l" in ic.TOOL_PROFILES["dnsx"]["argv"](["example.com"], 5)
    assert "-rl" not in ic.TOOL_PROFILES["tlsx"]["argv"](["example.com"], 5)
    assert "-auth=false" in ic.TOOL_PROFILES["asnmap"]["argv"](["example.com"], 5)
    assert "example.com" not in ic.TOOL_PROFILES["hakrawler"]["argv"](["example.com"], 5)
    assert ic.TOOL_PROFILES["interactsh-client"]["durationSec"] == 15
    assert ic.parse_tool_output("gau", "https://a.test/x\nhttps://a.test/x\n") == [
        {"tool": "gau", "url": "https://a.test/x"}]
    assert ic.parse_tool_output("hakrawler", '{"URL":"https://a.test/","Source":"href"}')[0]["url"] == "https://a.test/"
    out = ic.run_tracked(
        ["python3", "-c", "import sys; print(sys.stdin.read().strip()); print(bytes([0x8f]).decode('latin1'))"],
        input="https://example.com\n", timeout=10)
    assert "https://example.com" in out.stdout
