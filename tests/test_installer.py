#!/usr/bin/env python3
"""Behavioral tests for the 3.8.7 installer fix.

Regression target (owner screenshot): httpx installed, ffuf
"needs-restart", nuclei/subfinder/katana/dalfox/naabu/interactsh-client
"no-installer (needs go on PATH)". Every test here can fail against
the old logic: Go bootstrap winget->choco, registry PATH refresh,
go/bin merge, version-probe verification, honest per-tool failure,
live log streaming.
"""
import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

# Isolate HOME: probe_tool prefers ~/go/bin binaries, so a real
# nuclei/httpx installed there would leak past the fake `which`
# simulations below and read as already-installed.
_TEST_HOME = tempfile.mkdtemp(prefix="wand-test-home-")
os.environ["HOME"] = _TEST_HOME
os.environ["USERPROFILE"] = _TEST_HOME

import inspecto_companion as comp  # noqa: E402
import wand_install as wi

# Keep the real prebuilt installer for the Danny-log tests, which
# inject fake release/download functions; everywhere else stub it
# so no test touches the network.
REAL_INSTALL_PREBUILT = wi.install_prebuilt
wi.install_prebuilt = lambda name, log=lambda m: None, home=None: (False, 'stubbed in tests')

PY = sys.executable


def fake_which(present):
    return lambda name: ("/usr/bin/" + name) if name in present else None


def ok_probe(argv, timeout=20):
    return 0, argv[0] + " version 1.2.3"


class ScreenshotRegression(unittest.TestCase):
    def test_full_toolset_installs_in_one_session(self):
        present = {"winget", "choco", "python"}
        calls = []
        # winget id / choco pkg / pip pkg -> binary it provides.
        provides = {
            "ProjectDiscovery.Nuclei": "nuclei", "ffuf.ffuf": "ffuf",
            # No winget Ghidra package exists (2026-12-14 log);
            # prebuilt is stubbed here, so choco provides it.
            "Rizin.Rizin": "rizin", "Skylot.jadx": "jadx",
            "VirusTotal.YARA": "yara", "UPX.UPX": "upx",
            "ghidra": "analyzeHeadless",
            "radare2": "radare2", "apktool": "apktool",
            "wabt": "wasm2wat", "frida-tools": "frida-ps",
            "objection": "objection", "binwalk3": "binwalk",
            "flare-floss": "floss", "flare-capa": "capa",
            "EclipseAdoptium.Temurin.25.JDK": "java",
        }

        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
            if argv[-1:] == ["-version"] and "java" in argv[0]:
                return 0, 'openjdk version "25.0.1"'
            if argv[1:2] == ["-c"]:
                return 0, ROOT
            if on_line:
                on_line("working on " + argv[0])
            if argv[:2] == ["winget", "install"] and "GoLang.Go" in argv:
                present.add("go")
            elif argv[:2] == ["go", "install"]:
                pkg = argv[-1]
                name = pkg.split("/")[-1].split("@")[0]
                if name.startswith("v") and name[1:].isdigit():
                    name = pkg.split("/")[-2]  # dalfox/v2 -> dalfox
                present.add(name)
            elif argv[:2] == ["winget", "install"]:
                present.add(provides[argv[argv.index("--id") + 1]])
            elif argv[:2] == ["choco", "install"]:
                present.add(provides[argv[2]])
            elif argv[:4] == ["python", "-m", "pip", "install"]:
                present.add(provides[argv[-1]])
            return 0, "ok"

        logs = []
        results = wi.ensure_tools(
            wi.GUI_TOOLS, consent=True, runner=runner,
            which=fake_which(present), probe_runner=ok_probe,
            progress=lambda tool, msg: logs.append((tool, msg)),
            env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        statuses = {r["tool"]: r["status"] for r in results}
        self.assertEqual(set(statuses.values()), {"installed"}, statuses)
        self.assertNotIn("needs-restart", statuses.values())
        self.assertNotIn("no-installer", statuses.values())
        # Go bootstrapped exactly once, before any go install.
        go_boots = [c for c in calls if "GoLang.Go" in c]
        self.assertEqual(len(go_boots), 1)
        first_go_install = next(i for i, c in enumerate(calls)
                                if c[:2] == ["go", "install"])
        self.assertLess(calls.index(go_boots[0]), first_go_install)
        # Live log carried installer output lines, not just statuses.
        self.assertTrue(any("working on" in msg for _t, msg in logs))
        # Versions came from the probe.
        self.assertTrue(all(r["version"] for r in results))

    def test_winget_go_failure_falls_back_to_choco(self):
        present = {"winget", "choco"}
        calls = []

        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
            if argv[0] == "winget" and "GoLang.Go" in argv:
                return 1, "winget source unreachable"
            if argv[0] == "choco":
                present.add("go")
                return 0, "golang installed"
            if argv[:2] == ["go", "install"]:
                present.add("httpx")
                return 0, "ok"
            return 0, "ok"

        results = wi.ensure_tools(["httpx"], consent=True, runner=runner,
                                  which=fake_which(present),
                                  probe_runner=ok_probe,
                                  env={"PATH": "/usr/bin"},
                                  home="/home/tester")
        self.assertEqual(results[0]["status"], "installed")
        self.assertEqual([c[0] for c in calls[:2]], ["winget", "choco"])

    def test_bootstrap_failure_is_honest_and_winget_tools_still_run(self):
        present = {"winget"}

        def runner(argv, timeout=900, on_line=None):
            if "GoLang.Go" in argv:
                return 1, "no network"
            present.add("nuclei")
            return 0, "ok"

        results = wi.ensure_tools(
            ["subfinder", "nuclei"], consent=True, runner=runner,
            which=fake_which(present), probe_runner=ok_probe,
            env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        by_tool = {r["tool"]: r for r in results}
        self.assertEqual(by_tool["subfinder"]["status"], "failed")
        self.assertIn("Go bootstrap via winget", by_tool["subfinder"]
                      ["detail"])
        self.assertIn("no network", by_tool["subfinder"]["detail"])
        self.assertEqual(by_tool["nuclei"]["status"], "installed")

    def test_no_package_manager_at_all_says_install_go(self):
        results = wi.ensure_tools(
            ["httpx"], consent=True,
            runner=lambda argv, timeout=900, on_line=None: (0, ""),
            which=fake_which(set()), probe_runner=ok_probe,
            env={"PATH": "/usr/bin"}, home="/home/tester")
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("go.dev", results[0]["detail"])

    def test_true_no_installer_for_winget_only_profile(self):
        fake = {"binary": "faketool", "versionArgv": ["faketool", "-v"],
                "install": {"winget": ["winget", "install", "Fake.Tool"]},
                "rateMax": 1, "rateDefault": 1}
        with mock.patch.dict(wi.TOOL_PROFILES, {"faketool": fake}):
            results = wi.ensure_tools(
                ["faketool"], consent=True,
                runner=lambda argv, timeout=900, on_line=None: (0, ""),
                which=fake_which(set()), probe_runner=ok_probe,
                env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        self.assertEqual(results[0]["status"], "no-installer")
        self.assertIn("winget", results[0]["detail"])

    def test_re_gui_tools_installable_and_repos_cover_profiles(self):
        # GUI list = one-click install list: every entry must have
        # a recipe; detect/note-only RE tools stay out of it.
        for name in wi.GUI_TOOLS:
            self.assertTrue(wi.TOOL_PROFILES[name]["install"], name)
        for name in ("ghidra", "rizin", "radare2", "jadx", "apktool",
                     "frida-tools", "objection", "binwalk", "floss",
                     "capa", "yara", "wabt", "upx"):
            self.assertIn(name, wi.GUI_TOOLS)
        for name in ("detect-it-easy", "r2ghidra", "mobsf",
                     "binary-ninja", "ghidramcp", "cutter", "imhex"):
            self.assertNotIn(name, wi.GUI_TOOLS)
        self.assertEqual(set(wi.TOOL_REPOS), set(wi.TOOL_PROFILES))
        self.assertEqual(len(wi.TOOL_PROFILES), 35)
        self.assertEqual(len(wi.GUI_TOOLS), 28)

    def test_pip_recipe_usable_via_python_without_pip_on_path(self):
        self.assertEqual(
            wi.choose_installer("capa", fake_which({"python"})),
            "pip")
        self.assertIsNone(
            wi.choose_installer("capa", fake_which(set())))
        present = {"python"}
        calls = []

        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
            present.add("capa")
            return 0, "ok"

        results = wi.ensure_tools(
            ["capa"], consent=True, runner=runner,
            which=fake_which(present), probe_runner=ok_probe,
            env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        self.assertEqual(results[0]["status"], "installed")
        self.assertEqual(results[0]["installer"], "pip")
        self.assertEqual(calls[0][:4],
                         ["python", "-m", "pip", "install"])
        self.assertEqual(calls[0][-1], "flare-capa")

    def test_detect_only_re_tool_no_installer_with_note(self):
        results = wi.ensure_tools(
            ["detect-it-easy", "mobsf"], consent=True,
            runner=lambda argv, timeout=900, on_line=None: (0, ""),
            which=fake_which({"winget", "choco", "python", "go"}),
            probe_runner=ok_probe,
            env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        for result in results:
            self.assertEqual(result["status"], "no-installer")
            self.assertIn("detect-only", result["detail"])
        self.assertIn("diec", results[0]["detail"])
        self.assertIn("Docker", results[1]["detail"])


class PathRefresh(unittest.TestCase):
    def path_which(self, env, fake_fs):
        def which(name):
            for entry in env["PATH"].split(":"):
                candidate = entry.rstrip("/") + "/" + name
                if candidate in fake_fs:
                    return candidate
            return None
        return which

    def test_go_bin_tool_found_after_reopen_without_install(self):
        # httpx was go-installed yesterday into ~/go/bin, which is on
        # nobody's PATH. Refresh must surface it as already-installed.
        env = {"PATH": "/usr/bin"}
        fake_fs = {"/home/tester/go/bin/httpx"}
        calls = []
        results = wi.ensure_tools(
            ["httpx"], consent=True,
            runner=lambda argv, timeout=900, on_line=None:
                calls.append(argv) or (0, ""),
            which=self.path_which(env, fake_fs), probe_runner=ok_probe,
            env=env, home="/home/tester")
        self.assertEqual(results[0]["status"], "already-installed")
        self.assertEqual(results[0]["path"], "/home/tester/go/bin/httpx")
        self.assertEqual(calls, [])
        self.assertIn("/home/tester/go/bin", env["PATH"].split(":"))

    def test_registry_refresh_reveals_go_without_bootstrap(self):
        env = {"PATH": "/usr/bin"}
        fake_fs = {"/opt/go/bin/go", "/usr/bin/winget"}

        def runner(argv, timeout=900, on_line=None):
            self.assertNotIn("GoLang.Go", argv)
            fake_fs.add("/home/tester/go/bin/httpx")
            return 0, "ok"

        results = wi.ensure_tools(
            ["httpx"], consent=True, runner=runner,
            which=self.path_which(env, fake_fs), probe_runner=ok_probe,
            registry_reader=lambda: ["/opt/go/bin"],
            env=env, home="/home/tester")
        self.assertEqual(results[0]["status"], "installed")
        self.assertEqual(results[0]["installer"], "go")

    def test_merge_path_dedupes_case_insensitively_on_windows(self):
        merged = comp.merge_path_entries(
            r"C:\Windows;C:\Program Files\Go\bin\\",
            [r"c:\program files\go\bin", r"C:\Users\d\go\bin"],
            sep=";")
        self.assertEqual(merged.split(";"),
                         [r"C:\Windows", r"C:\Program Files\Go\bin\\",
                          r"C:\Users\d\go\bin"])

    def test_go_bin_dirs_gobin_gopath_home(self):
        dirs = comp.go_bin_dirs(
            {"GOBIN": "/opt/gobin", "GOPATH": "/a/go:/b/go"},
            home="/home/tester")
        self.assertEqual(dirs, ["/opt/gobin", "/a/go/bin", "/b/go/bin",
                                "/home/tester/go/bin"])

    def test_registry_entries_via_mocked_winreg(self):
        class FakeKey:
            def __init__(self, value):
                self.value = value

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class FakeWinreg:
            HKEY_LOCAL_MACHINE = 1
            HKEY_CURRENT_USER = 2

            @staticmethod
            def OpenKey(hive, subkey):
                if hive == 1:
                    return FakeKey(r"C:\Windows;C:\Program Files\Go\bin")
                return FakeKey(r"$HOME\go\bin;")

            @staticmethod
            def QueryValueEx(key, name):
                assert name == "Path"
                return key.value, 1

        with mock.patch.dict(os.environ, {"HOME": "/home/tester"}):
            entries = comp.registry_path_entries(FakeWinreg)
        self.assertEqual(entries, [r"C:\Windows",
                                   r"C:\Program Files\Go\bin",
                                   r"/home/tester\go\bin"])

    def test_registry_entries_empty_off_windows(self):
        if sys.platform.startswith("win"):
            self.skipTest("Windows host reads the real registry")
        self.assertEqual(comp.registry_path_entries(), [])


class Verification(unittest.TestCase):
    def test_installer_exit0_but_binary_missing_is_failed(self):
        present = {"winget", "go"}
        results = wi.ensure_tools(
            ["katana"], consent=True,
            runner=lambda argv, timeout=900, on_line=None: (0, "done"),
            which=fake_which(present), probe_runner=ok_probe,
            env={"PATH": "/usr/bin"}, home="/home/tester")
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("still not on PATH after a registry refresh",
                      results[0]["detail"])
        self.assertIn("/home/tester/go/bin", results[0]["detail"])

    def test_broken_binary_reinstalled_then_verified(self):
        present = {"winget", "go", "dalfox"}
        probes = [(1, "exec format error"), (0, "dalfox version 2.0")]
        results = wi.ensure_tools(
            ["dalfox"], consent=True,
            runner=lambda argv, timeout=900, on_line=None: (0, "ok"),
            which=fake_which(present),
            probe_runner=lambda argv, timeout=20: probes.pop(0),
            env={"PATH": "/usr/bin"},
            home=tempfile.mkdtemp(prefix="wand-full-home-"))
        self.assertEqual(results[0]["status"], "installed")
        self.assertEqual(results[0]["version"], "dalfox version 2.0")

    def test_broken_binary_still_broken_is_failed(self):
        present = {"winget", "go", "dalfox"}
        results = wi.ensure_tools(
            ["dalfox"], consent=True,
            runner=lambda argv, timeout=900, on_line=None: (0, "ok"),
            which=fake_which(present),
            probe_runner=lambda argv, timeout=20: (1, "boom"),
            env={"PATH": "/usr/bin"}, home="/home/tester")
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("version probe exited 1", results[0]["detail"])

    def test_no_consent_leaves_path_and_runner_untouched(self):
        env = {"PATH": "/usr/bin"}
        calls = []
        results = wi.ensure_tools(
            ["httpx"], consent=False,
            runner=lambda argv, timeout=900, on_line=None:
                calls.append(argv) or (0, ""),
            which=fake_which({"winget"}), probe_runner=ok_probe,
            env=env, home="/home/tester")
        self.assertEqual(results[0]["status"], "consent-required")
        self.assertEqual(calls, [])
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_install_summary_counts_and_names_failures(self):
        summary = wi.install_summary([
            {"tool": "httpx", "status": "installed"},
            {"tool": "nuclei", "status": "already-installed"},
            {"tool": "dalfox", "status": "failed"},
            {"tool": "naabu", "status": "no-installer"}])
        self.assertIn("1 installed", summary)
        self.assertIn("1 already there", summary)
        self.assertIn("2 failed: dalfox, naabu", summary)


class StreamingRunner(unittest.TestCase):
    def test_lines_stream_and_tail_returned(self):
        lines = []
        rc, tail = wi.default_runner(
            [PY, "-c", "print('line-one'); print('line-two')"],
            timeout=30, on_line=lines.append)
        self.assertEqual(rc, 0)
        self.assertEqual(lines, ["line-one", "line-two"])
        self.assertIn("line-two", tail)

    def test_missing_executable(self):
        rc, tail = wi.default_runner(["definitely-not-a-real-binary-xyz"],
                                     timeout=10)
        self.assertIsNone(rc)
        self.assertIn("not found", tail)

    def test_timeout_kills_and_reports(self):
        rc, tail = wi.default_runner(
            [PY, "-c", "import time; time.sleep(30)"], timeout=1)
        self.assertIsNone(rc)
        self.assertIn("timed out", tail)


class CompanionInstall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.c = comp.Companion({
            "fences": [self.tmp], "profiles": {},
            "_configDir": self.tmp, "toolUpdateCheck": False,
            "auditLog": os.path.join(self.tmp, "audit.jsonl")})

    def test_companion_bootstraps_go_then_installs_and_verifies(self):
        present = {"winget"}
        calls = []

        def fake_run_fixed(argv, timeout=60, cwd=None):
            calls.append(argv)
            if "GoLang.Go" in argv:
                present.add("go")
                return {"exitCode": 0, "timedOut": False, "stdout": "",
                        "stderr": "", "durationSec": 0.1}
            if argv[:2] == ["go", "install"]:
                present.add("httpx")
                return {"exitCode": 0, "timedOut": False, "stdout": "",
                        "stderr": "", "durationSec": 0.1}
            return {"exitCode": 0, "timedOut": False,
                    "stdout": "httpx version 1.0", "stderr": "",
                    "durationSec": 0.1}

        with mock.patch.object(comp.shutil, "which",
                               fake_which(present)), \
                mock.patch.object(comp.Companion, "_run_fixed",
                                  lambda self, argv, timeout=60,
                                  cwd=None, read_only=False, stdin_text=None: fake_run_fixed(argv)):
            out = self.c.cmd_tools({"action": "install", "tool": "httpx"})
        self.assertTrue(out["installed"])
        self.assertTrue(out["verified"])
        self.assertEqual(out["bootstrap"][0]["manager"], "winget")
        self.assertTrue(out["bootstrap"][0]["goFound"])
        self.assertIn("GoLang.Go", calls[0])

    def test_recon_and_job_write_audit_summaries(self):
        out = self.c.cmd_recon({"preset": "light",
                                "targets": ["example.com"],
                                "eventBudget": 25})
        self.assertEqual(out["eventBudget"], 25)
        job = self.c.cmd_job({"profile": "dev", "steps": []})
        self.assertTrue(job["ok"])
        with open(os.path.join(self.tmp, "audit.jsonl"),
                  encoding="utf-8") as fh:
            records = [json.loads(line) for line in fh if line.strip()]
        recon = [r for r in records if r.get("kind") == "recon"]
        jobs = [r for r in records if r.get("kind") == "job"]
        self.assertEqual(len(recon), 1)
        self.assertEqual(recon[0]["eventBudget"], 25)
        self.assertIn("spent", recon[0])
        self.assertEqual(len(jobs), 1)
        self.assertTrue(jobs[0]["ok"])

    def test_summarize_audit_findings_not_double_counted(self):
        records = [
            {"ts": 1, "tool": "httpx", "exitCode": 0, "findingCount": 3},
            {"ts": 2, "kind": "recon", "preset": "light", "spent": 3,
             "eventBudget": 25, "findingCount": 3, "exitCode": 0},
            {"ts": 3, "tool": "nuclei", "exitCode": 1, "findingCount": 1},
        ]
        summary = wi.summarize_audit(records)
        self.assertEqual(summary["findings"], 4)
        self.assertEqual(summary["reconRuns"], 1)
        self.assertEqual(summary["lastRecon"]["spent"], 3)
        self.assertEqual(summary["failCount"], 1)



class ToolUpdateCheck(unittest.TestCase):
    """Daily scan: installed vs latest upstream, honest unknowns."""

    def _probe(self, table):
        return lambda name: table[name]

    def test_parse_version_real_probe_lines(self):
        self.assertEqual(
            wi.parse_version("[INF] Nuclei Engine Version: v3.11.1"),
            (3, 11, 1))
        self.assertEqual(wi.parse_version("ffuf version: 2.3.0"),
                         (2, 3, 0))
        self.assertEqual(wi.parse_version("alfox v2.13.1"), (2, 13, 1))
        self.assertEqual(wi.parse_version("v2.17.0"), (2, 17, 0))
        self.assertIsNone(wi.parse_version("usage: hakrawler [flags]"))
        self.assertTrue(wi.is_newer((3, 12, 0), (3, 11, 1)))
        self.assertFalse(wi.is_newer((3, 11, 1), (3, 11, 1)))
        self.assertFalse(wi.is_newer(None, (1, 0, 0)))

    def test_check_rows_outdated_current_missing_unknown_failed(self):
        table = {
            "nuclei": {"verified": True, "found": True,
                       "version": "[INF] Nuclei Engine Version: v3.11.1"},
            "httpx": {"verified": True, "found": True,
                      "version": "[INF] Current Version: v1.13.1"},
            "dnsx": {"verified": False, "found": False,
                     "version": None},
            "hakrawler": {"verified": True, "found": True,
                          "version": "usage: hakrawler"},
            "katana": {"verified": True, "found": True,
                       "version": "Current version: v1.9.0"},
        }
        tags = {"projectdiscovery/nuclei": "v3.12.0",
                "projectdiscovery/httpx": "v1.13.1",
                "hakluke/hakrawler": "v2.1.0"}
        def fetcher(repo):
            if repo == "projectdiscovery/katana":
                raise OSError("network down")
            return tags[repo]
        rows = {r["tool"]: r for r in wi.check_tool_updates(
            list(table), probe_fn=self._probe(table), fetcher=fetcher)}
        self.assertEqual(rows["nuclei"]["status"], "update-available")
        self.assertTrue(rows["nuclei"]["updateAvailable"])
        self.assertEqual(rows["nuclei"]["latestVersion"], "v3.12.0")
        self.assertEqual(rows["httpx"]["status"], "up-to-date")
        self.assertFalse(rows["httpx"]["updateAvailable"])
        self.assertEqual(rows["dnsx"]["status"], "not-installed")
        self.assertIsNone(rows["dnsx"]["updateAvailable"])
        self.assertEqual(rows["hakrawler"]["status"],
                         "unknown-version")
        self.assertIsNone(rows["hakrawler"]["updateAvailable"])
        self.assertEqual(rows["katana"]["status"], "check-failed")
        self.assertIn("network down", rows["katana"]["detail"])

    def _rows(self):
        return [
            {"tool": "nuclei", "status": "update-available",
             "installedVersion": "v3.11.1", "latestVersion": "v3.12.0",
             "updateAvailable": True, "detail": None},
            {"tool": "httpx", "status": "up-to-date",
             "installedVersion": "v1.13.1", "latestVersion": "v1.13.1",
             "updateAvailable": False, "detail": None},
        ]

    def test_auto_update_off_reports_waiting_and_installs_nothing(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            state_path = os.path.join(tmp, "wand-update-state.json")
            state = wi.run_tool_update(
                auto_update=False, check_fn=lambda names: self._rows(),
                ensure_fn=lambda *a, **k: calls.append((a, k)) or [],
                state_path=state_path, now=1000.0)
            self.assertEqual(calls, [])
            self.assertEqual(state["outdated"], ["nuclei"])
            self.assertEqual(state["updated"], [])
            self.assertIn("auto-update off", state["summary"])
            saved = wi.load_update_state(state_path)
            self.assertEqual(saved["checkedAt"], 1000.0)
            self.assertEqual(saved["outdated"], ["nuclei"])

    def test_auto_update_on_forces_reinstall_and_reports_failure(self):
        seen = {}
        def ensure(names, consent, force=(), progress=None):
            seen["names"] = names
            seen["force"] = list(force)
            seen["consent"] = consent
            return [{"tool": "nuclei", "status": "failed",
                     "detail": "Defender blocked it"}]
        state = wi.run_tool_update(
            auto_update=True, check_fn=lambda names: self._rows(),
            ensure_fn=ensure, now=2000.0)
        self.assertEqual(seen["names"], ["nuclei"])
        self.assertEqual(seen["force"], ["nuclei"])
        self.assertTrue(seen["consent"])
        self.assertEqual(state["updated"], [])
        self.assertEqual(state["failed"][0]["tool"], "nuclei")
        self.assertIn("failed", state["summary"])

    def test_ensure_tools_force_reinstalls_verified_tool(self):
        calls = []
        def runner(argv, timeout=900):
            calls.append(argv)
            return 0, "ok"
        # Without force the verified tool is skipped (existing rule);
        # with force the installer actually runs again.
        skipped = wi.ensure_tools(
            ["ffuf"], consent=True, runner=runner,
            which=fake_which({"ffuf", "winget"}),
            probe_runner=lambda argv, timeout=20: (0, "ffuf 2.3.0"))
        self.assertEqual(skipped[0]["status"], "already-installed")
        self.assertEqual(calls, [])
        forced = wi.ensure_tools(
            ["ffuf"], consent=True, runner=runner, force=["ffuf"],
            which=fake_which({"ffuf", "winget"}),
            probe_runner=lambda argv, timeout=20: (0, "ffuf 2.4.0"))
        self.assertEqual(forced[0]["status"], "installed")
        self.assertEqual(len(calls), 1)

    def test_format_update_status_honest_states(self):
        self.assertIn("has not run yet",
                      wi.format_update_status(None, True))
        state = {"checkedAt": 1000.0,
                 "summary": "1 update(s) available: nuclei "
                            "(auto-update off)"}
        text = wi.format_update_status(state, False, now=1000 + 7200)
        self.assertIn("checked 2h ago", text)
        self.assertIn("auto-update off", text)




class HelpProbeTest(unittest.TestCase):
    """hakrawler/waybackurls have no version flag; Go flag -h exits 2
    with usage. That must verify, exit 2 without usage must not."""

    def test_hakrawler_help_exit2_verifies(self):
        from wand_install import probe_tool
        out = probe_tool(
            "hakrawler", which=lambda b: "/x/hakrawler",
            probe_runner=lambda argv, timeout=20: (
                2, "Usage of hakrawler:\n  -t int threads"))
        self.assertTrue(out["verified"])
        self.assertTrue(out["installed"])

    def test_waybackurls_help_exit2_verifies(self):
        from wand_install import probe_tool
        out = probe_tool(
            "waybackurls", which=lambda b: "/x/waybackurls",
            probe_runner=lambda argv, timeout=20: (
                2, "Usage of waybackurls:\n  -dates"))
        self.assertTrue(out["verified"])

    def test_exit2_without_usage_still_fails(self):
        from wand_install import probe_tool
        out = probe_tool(
            "hakrawler", which=lambda b: "/x/hakrawler",
            probe_runner=lambda argv, timeout=20: (2, "exec format error"))
        self.assertFalse(out["verified"])

    def test_version_tool_exit2_still_fails(self):
        from wand_install import probe_tool
        out = probe_tool(
            "nuclei", which=lambda b: "/x/nuclei",
            probe_runner=lambda argv, timeout=20: (2, "Usage of nuclei:"))
        self.assertFalse(out["verified"])


class HelpProbeTailTest(unittest.TestCase):
    """Danny log 2026-12-14: hakrawler binary present, ensure_tools
    kept reinstalling and failing probe exited 2. Long help output
    tail-truncated loses the Usage header; flag lines must verify,
    and ensure_tools must report already-installed, never reinstall."""

    LONG_HELP = ("Usage of C:\\Users\\AD\\go\\bin\\hakrawler.exe:\n"
                 + "".join("  -opt%d string\n        description %d\n"
                           % (i, i) for i in range(40))
                 + "  -u string\n        url to crawl\n"
                 + "  -unique\n        only print unique urls\n")

    def test_tail_only_flag_lines_verify(self):
        from wand_install import probe_tool
        tail = self.LONG_HELP[-500:]
        self.assertNotIn("usage", tail.lower())
        out = probe_tool(
            "hakrawler", which=lambda b: "/x/hakrawler",
            probe_runner=lambda argv, timeout=20: (2, tail))
        self.assertTrue(out["verified"])

    def test_ensure_tools_hakrawler_already_installed(self):
        import wand_install as wi
        calls = []
        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
            return 2, self.LONG_HELP[-500:]
        out = wi.ensure_tools(
            ["hakrawler"], consent=True, runner=runner,
            which=lambda b: "/x/" + b,
            probe_runner=lambda argv, timeout=20: (2, self.LONG_HELP[-500:]))
        self.assertEqual(out[0]["status"], "already-installed")
        self.assertEqual(calls, [])

    def test_default_runner_keeps_head_and_tail(self):
        import sys
        import wand_install as wi
        rc, out = wi.default_runner(
            [sys.executable, "-c",
             "print('Usage of hakrawler:'); print('x' * 3000);"
             "print('  -unique')"], timeout=30)
        self.assertEqual(rc, 0)
        self.assertIn("Usage of hakrawler:", out)
        self.assertIn("-unique", out)

class DannyLog20261214(unittest.TestCase):
    """Simulates Danny's 2026-12-14 installer log, failure by
    failure: ghidra winget id not found; radare2/apktool/wabt
    choco-only with no choco; jadx winget alias jadx-gui only;
    binwalk pip --user Scripts off PATH; floss pip MSVC build;
    yara winget alias invisible in-session. Each must end with a
    probe-verified CLI binary or an honest failure - never a fake
    installed."""

    def _zip(self, files):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for name, data in files.items():
                zf.writestr(name, data)
        return buf.getvalue()

    def _tar_gz(self, files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        return buf.getvalue()

    def _fake_release(self, assets):
        """assets: {name: bytes} -> (release_fetcher, downloader)."""
        def fetcher(repo):
            return {"assets": [
                {"name": n, "browser_download_url": "fake://" + n}
                for n in assets]}

        def downloader(url, dest, log=lambda m: None):
            with open(dest, "wb") as fh:
                fh.write(assets[url[len("fake://"):]])

        return fetcher, downloader

    def _install(self, name, assets, home, system="Windows",
                 arch="AMD64", which=None):
        fetcher, downloader = self._fake_release(assets)
        return REAL_INSTALL_PREBUILT(
            name, home=home, system=system, arch=arch,
            release_fetcher=fetcher, downloader=downloader,
            which=which or (lambda b: "/usr/bin/" + b))

    def _touch(self, path, data=b"fake"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    # -- ghidra: bad winget id gone, official zip route -----------
    def test_ghidra_no_winget_id_prebuilt_zip_probe(self):
        profile = comp.TOOL_PROFILES["ghidra"]
        self.assertNotIn("winget", profile["install"])
        for prof in comp.TOOL_PROFILES.values():
            for argv in prof["install"].values():
                self.assertNotIn("NationalSecurityAgency.Ghidra",
                                 argv)
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("ghidra", {
                "ghidra_12.2_PUBLIC_20261016.zip": self._zip({
                    "ghidra_12.2_PUBLIC/support/analyzeHeadless.bat":
                        b"@echo off",
                    "ghidra_12.2_PUBLIC/Ghidra/Features/x.jar":
                        b"jar"})}, home)
            self.assertTrue(ok, detail)
            self.assertTrue(detail.endswith(
                os.path.join("support", "analyzeHeadless.bat")),
                detail)
            seen = []

            def probe(argv, timeout=20):
                seen.append(argv)
                return 1, "Usage: analyzeHeadless <project>"

            out = wi.probe_tool(
                "ghidra", which=lambda b: None, probe_runner=probe,
                env={"PATH": "/usr/bin",
                     "LOCALAPPDATA": os.path.join(home, "Local")},
                home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(seen[0][0], detail)

    def test_ghidra_missing_java_warns_and_probe_decides(self):
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("ghidra", {
                "ghidra_12.2_PUBLIC_20261016.zip": self._zip({
                    "ghidra_12.2_PUBLIC/support/analyzeHeadless.bat":
                        b"@echo off"})}, home,
                which=lambda b: None)
            self.assertTrue(ok, detail)
            self.assertIn("JDK 25+", detail)
            # No java -> probe fails -> never reported installed.
            out = wi.probe_tool(
                "ghidra", which=lambda b: None,
                probe_runner=lambda argv, timeout=20: (
                    1, "'java' is not recognized"),
                env={"PATH": "/usr/bin"}, home=home)
            self.assertTrue(out["found"])
            self.assertFalse(out["verified"])
            self.assertFalse(out["installed"])

    # -- radare2/apktool/wabt/floss: choco/pip not required -------
    def test_prebuilt_asset_selection_official_names(self):
        cases = [
            ("radare2", ["r2blob-6.2.6-w64.zip",
                         "radare2-6.2.6-w32.zip",
                         "radare2-6.2.6-w64-arm64.zip",
                         "radare2-6.2.6-w64.zip"],
             "radare2-6.2.6-w64.zip"),
            ("apktool", ["apktool_3.0.3.jar"], "apktool_3.0.3.jar"),
            ("wabt", ["wabt-1.0.42-windows-x64.tar.gz.sha256",
                      "wabt-1.0.42-linux-x64.tar.gz",
                      "wabt-1.0.42-windows-x64.tar.gz"],
             "wabt-1.0.42-windows-x64.tar.gz"),
            ("floss", ["floss-v3.2.0-linux.zip",
                       "floss-v3.2.0-windows.zip"],
             "floss-v3.2.0-windows.zip"),
            ("jadx", ["jadx-gui-1.5.7-win.zip",
                      "jadx-gui-1.5.7.msi", "jadx-1.5.7.zip"],
             "jadx-1.5.7.zip"),
            ("yara", ["yara-4.6.0-2443-win32.zip",
                      "yara-4.6.0-2443-win64.zip"],
             "yara-4.6.0-2443-win64.zip"),
            ("ghidra", ["ghidra_12.2_PUBLIC_20261016.zip"],
             "ghidra_12.2_PUBLIC_20261016.zip"),
        ]
        for name, assets, want in cases:
            picked = wi.select_prebuilt_asset(
                name, assets, system="Windows", arch="AMD64")
            self.assertEqual(picked["name"], want, name)
        # radare2 has no official Linux CLI archive: honest None,
        # not a guessed asset.
        self.assertIsNone(wi.select_prebuilt_asset(
            "radare2", ["radare2-6.2.6-w64.zip",
                        "radare2-6.2.6.tar.xz"],
            system="Linux", arch="x86_64"))

    def test_choco_only_tools_install_via_prebuilt_no_choco(self):
        archives = {
            "radare2": {"radare2-6.2.6-w64.zip": self._zip({
                "radare2-6.2.6-w64/bin/radare2.exe": b"MZ",
                "radare2-6.2.6-w64/bin/r2.exe": b"MZ"})},
            "apktool": {"apktool_3.0.3.jar": b"jar-bytes"},
            "wabt": {"wabt-1.0.42-windows-x64.tar.gz": self._tar_gz({
                "wabt-1.0.42/bin/wasm2wat.exe": b"MZ",
                "wabt-1.0.42/bin/wat2wasm.exe": b"MZ"})},
            "floss": {"floss-v3.2.0-windows.zip": self._zip({
                "floss.exe": b"MZ"})},
        }
        for name, assets in archives.items():
            with tempfile.TemporaryDirectory() as home:
                ok, detail = self._install(name, assets, home)
                self.assertTrue(ok, (name, detail))
                self.assertTrue(os.path.isfile(
                    detail.split(" (warning")[0]), detail)
                out = wi.probe_tool(
                    name, which=lambda b: None,
                    probe_runner=ok_probe,
                    env={"PATH": "/usr/bin",
                         "LOCALAPPDATA": os.path.join(home, "Local")},
                    home=home)
                self.assertTrue(out["verified"], (name, out))
        # apktool wrapper really runs the jar through java.
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install(
                "apktool", {"apktool_3.0.3.jar": b"jar"}, home)
            self.assertTrue(ok, detail)
            self.assertTrue(detail.endswith("apktool.bat"), detail)
            with open(detail, encoding="utf-8") as fh:
                self.assertIn('java -jar "%~dp0apktool.jar" %*',
                              fh.read())
            self.assertTrue(os.path.isfile(
                os.path.join(os.path.dirname(detail),
                             "apktool.jar")))

    def test_ensure_tools_no_choco_no_pip_build_still_installs(self):
        # Danny machine shape: winget + python, NO choco. Prebuilt
        # route must carry radare2/apktool/wabt/floss; the package
        # runner must never be called for them (floss pip would die
        # building binary2strings without MSVC).
        binaries = {"radare2": "radare2.exe",
                    "apktool": "apktool.bat",
                    "wabt": "wasm2wat.exe", "floss": "floss.exe"}
        with tempfile.TemporaryDirectory() as home:
            def fake_prebuilt(name, log=lambda m: None, home=None):
                path = self._touch(os.path.join(
                    home, ".inspecto-wand", "tools", name,
                    binaries[name]))
                return True, path

            calls = []
            with mock.patch.object(wi, "install_prebuilt",
                                   fake_prebuilt):
                results = wi.ensure_tools(
                    list(binaries), consent=True,
                    runner=lambda argv, timeout=900, on_line=None:
                        calls.append(argv) or (0, "ok"),
                    which=fake_which({"winget", "python"}),
                    probe_runner=ok_probe,
                    env={"PATH": "/usr/bin"}, home=home)
            self.assertEqual(calls, [])
            for result in results:
                self.assertEqual(result["status"], "installed",
                                 result)
                self.assertEqual(result["installer"], "prebuilt")

    def test_floss_pip_msvc_failure_is_honest_when_prebuilt_fails(self):
        with tempfile.TemporaryDirectory() as home:
            def runner(argv, timeout=900, on_line=None):
                return 1, ("error: Microsoft Visual C++ 14.0 or "
                           "greater is required to build "
                           "binary2strings")
            with mock.patch.object(
                    wi, "install_prebuilt",
                    lambda name, log=lambda m: None, home=None:
                        (False, "network unreachable")):
                results = wi.ensure_tools(
                    ["floss"], consent=True, runner=runner,
                    which=fake_which({"python"}),
                    probe_runner=ok_probe,
                    env={"PATH": "/usr/bin"}, home=home)
            self.assertEqual(results[0]["status"], "failed")
            self.assertIn("prebuilt: network unreachable",
                          results[0]["detail"])
            self.assertIn("binary2strings", results[0]["detail"])

    # -- jadx: GUI alias only vs CLI in Packages -------------------
    def test_jadx_cli_found_in_winget_packages_gui_ignored(self):
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            links = os.path.join(local, "Microsoft", "WinGet",
                                 "Links")
            self._touch(os.path.join(links, "jadx-gui.exe"))
            pkg = os.path.join(
                local, "Microsoft", "WinGet", "Packages",
                "Skylot.jadx_Microsoft.Winget.Source_8wekyb3d8bbwe",
                "jadx-1.5.7")
            cli = self._touch(os.path.join(pkg, "bin", "jadx.bat"))
            self._touch(os.path.join(pkg, "bin", "jadx-gui.bat"))
            env = {"PATH": "/usr/bin", "LOCALAPPDATA": local}
            seen = []
            out = wi.probe_tool(
                "jadx", which=lambda b: None,
                probe_runner=lambda argv, timeout=20:
                    seen.append(argv) or (0, "1.5.7"),
                env=env, home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], cli)
            self.assertEqual(seen[0][0], cli)

    def test_jadx_gui_only_is_not_installed_and_never_probed(self):
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Links",
                "jadx-gui.exe"))
            self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Packages",
                "Skylot.jadx_x", "jadx-gui.exe"))
            probed = []
            out = wi.probe_tool(
                "jadx", which=lambda b: None,
                probe_runner=lambda argv, timeout=20:
                    probed.append(argv) or (0, "gui"),
                env={"PATH": "/usr/bin", "LOCALAPPDATA": local},
                home=home)
            self.assertFalse(out["found"], out)
            self.assertFalse(out["installed"])
            self.assertEqual(probed, [])

    def test_jadx_prebuilt_zip_cli_not_gui(self):
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("jadx", {
                "jadx-gui-1.5.7-win.zip": self._zip(
                    {"jadx-gui.exe": b"MZ"}),
                "jadx-1.5.7.zip": self._zip({
                    "bin/jadx.bat": b"@echo off",
                    "bin/jadx-gui.bat": b"@echo off",
                    "lib/jadx-cli.jar": b"jar"})}, home)
            self.assertTrue(ok, detail)
            self.assertTrue(detail.endswith(
                os.path.join("bin", "jadx.bat")), detail)

    # -- binwalk: pip --user Scripts --------------------------------
    def test_binwalk_in_python_user_scripts_found_and_on_path(self):
        with tempfile.TemporaryDirectory() as home:
            roaming = os.path.join(home, "AppData", "Roaming")
            scripts = os.path.join(roaming, "Python", "Python312",
                                   "Scripts")
            exe = self._touch(os.path.join(scripts, "binwalk.exe"))
            local = os.path.join(home, "AppData", "Local")
            system_scripts = os.path.join(
                local, "Programs", "Python", "Python312", "Scripts")
            os.makedirs(system_scripts)
            env = {"PATH": "/usr/bin", "APPDATA": roaming,
                   "LOCALAPPDATA": local}
            self.assertIn(scripts,
                          comp.python_scripts_dirs(env, home=home))
            self.assertIn(system_scripts,
                          comp.python_scripts_dirs(env, home=home))
            merged = comp.refresh_process_path(
                env=dict(env), registry_reader=lambda: [],
                home=home)
            self.assertIn(scripts, merged.split(os.pathsep))
            self.assertIn(os.path.join(local, "Microsoft", "WinGet",
                                       "Links"),
                          merged.split(os.pathsep))
            out = wi.probe_tool(
                "binwalk", which=lambda b: None,
                probe_runner=ok_probe, env=env, home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], exe)
            # Already there: ensure_tools must not re-run pip.
            calls = []
            results = wi.ensure_tools(
                ["binwalk"], consent=True,
                runner=lambda argv, timeout=900, on_line=None:
                    calls.append(argv) or (0, "ok"),
                which=lambda b: None, probe_runner=ok_probe,
                env=dict(env), home=home)
            self.assertEqual(results[0]["status"],
                             "already-installed")
            self.assertEqual(calls, [])

    # -- yara: alias invisible in-session ---------------------------
    def test_yara64_in_winget_packages_found_same_session(self):
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            exe = self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Packages",
                "VirusTotal.YARA_Microsoft.Winget.Source_x",
                "yara64.exe"))
            out = wi.probe_tool(
                "yara", which=lambda b: None,
                probe_runner=lambda argv, timeout=20:
                    (0, "4.6.0"),
                env={"PATH": "/usr/bin", "LOCALAPPDATA": local},
                home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], exe)

    def test_packages_walk_cache_invalidates_on_new_package(self):
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            packages = os.path.join(local, "Microsoft", "WinGet",
                                    "Packages")
            os.makedirs(packages)
            env = {"PATH": "/usr/bin", "LOCALAPPDATA": local}
            out = wi.probe_tool(
                "yara", which=lambda b: None,
                probe_runner=ok_probe, env=env, home=home)
            self.assertFalse(out["found"])
            # winget installs into a NEW package dir seconds later;
            # the cached walk must not hide it in the same session.
            exe = self._touch(os.path.join(
                packages, "VirusTotal.YARA_x", "yara64.exe"))
            out = wi.probe_tool(
                "yara", which=lambda b: None,
                probe_runner=ok_probe, env=env, home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], exe)

    def test_yara_prebuilt_win64_alias_and_broken_shim_fallthrough(self):
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("yara", {
                "yara-4.6.0-2443-win64.zip": self._zip({
                    "yara64.exe": b"MZ", "yarac64.exe": b"MZ"})},
                home)
            self.assertTrue(ok, detail)
            self.assertTrue(detail.endswith("yara64.exe"), detail)
        # Broken Links shim must not mask the real Packages binary.
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            shim = self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Links", "yara.exe"))
            real = self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Packages",
                "VirusTotal.YARA_x", "yara64.exe"))

            def probe(argv, timeout=20):
                if argv[0] == shim:
                    return 1, "shim target missing"
                return 0, "4.6.0"

            out = wi.probe_tool(
                "yara", which=lambda b: None, probe_runner=probe,
                env={"PATH": "/usr/bin", "LOCALAPPDATA": local},
                home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], real)

    # -- no fake installed, archive safety --------------------------
    def test_prebuilt_binary_that_fails_probe_is_failed(self):
        with tempfile.TemporaryDirectory() as home:
            def fake_prebuilt(name, log=lambda m: None, home=None):
                path = self._touch(os.path.join(
                    home, ".inspecto-wand", "tools", name,
                    "floss.exe"))
                return True, path

            with mock.patch.object(wi, "install_prebuilt",
                                   fake_prebuilt):
                results = wi.ensure_tools(
                    ["floss"], consent=True,
                    runner=lambda argv, timeout=900, on_line=None:
                        (1, "pip also failed"),
                    which=fake_which({"python"}),
                    probe_runner=lambda argv, timeout=20:
                        (1, "exec format error"),
                    env={"PATH": "/usr/bin"}, home=home)
            self.assertEqual(results[0]["status"], "failed")
            self.assertIn("version probe exited 1",
                          results[0]["detail"])

    def test_wabt_checksum_mismatch_refused(self):
        archive = self._tar_gz({"wabt-1.0.42/bin/wasm2wat.exe":
                                b"MZ"})
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("wabt", {
                "wabt-1.0.42-windows-x64.tar.gz": archive,
                "wabt-1.0.42-windows-x64.tar.gz.sha256":
                    ("0" * 64 + "  wabt-1.0.42-windows-x64.tar.gz"
                     ).encode()}, home)
            self.assertFalse(ok)
            self.assertIn("checksum mismatch", detail)
            self.assertFalse(os.path.isdir(os.path.join(
                home, ".inspecto-wand", "tools", "wabt")))
            good = hashlib.sha256(archive).hexdigest()
            ok, detail = self._install("wabt", {
                "wabt-1.0.42-windows-x64.tar.gz": archive,
                "wabt-1.0.42-windows-x64.tar.gz.sha256":
                    (good + "  wabt-1.0.42-windows-x64.tar.gz"
                     ).encode()}, home)
            self.assertTrue(ok, detail)

    def test_archive_path_traversal_refused(self):
        with tempfile.TemporaryDirectory() as home:
            ok, detail = self._install("floss", {
                "floss-v3.2.0-windows.zip": self._zip({
                    "../evil.exe": b"MZ", "floss.exe": b"MZ"})},
                home)
            self.assertFalse(ok)
            self.assertIn("escapes destination", detail)
            self.assertFalse(os.path.exists(os.path.join(
                home, ".inspecto-wand", "tools", "evil.exe")))

    def test_bat_launchers_wrap_through_cmd_on_windows(self):
        self.assertEqual(
            comp.executable_argv(
                [r"C:\tools\jadx\bin\jadx.bat", "--version"],
                system="Windows"),
            ["cmd.exe", "/c", r"C:\tools\jadx\bin\jadx.bat",
             "--version"])
        self.assertEqual(
            comp.executable_argv(["yara64.exe", "--version"],
                                 system="Windows"),
            ["yara64.exe", "--version"])
        self.assertEqual(
            comp.executable_argv(["/x/apktool", "--version"],
                                 system="Linux"),
            ["/x/apktool", "--version"])

    # -- companion detect/run/install share the resolved path ------
    def test_companion_run_uses_detect_verified_path(self):
        with tempfile.TemporaryDirectory() as home:
            local = os.path.join(home, "AppData", "Local")
            cli = self._touch(os.path.join(
                local, "Microsoft", "WinGet", "Packages",
                "Skylot.jadx_x", "jadx-1.5.7", "bin", "jadx.bat"))
            fence = os.path.join(home, "fence")
            os.makedirs(fence)
            sample = self._touch(os.path.join(fence, "app.apk"))
            companion = comp.Companion({
                "fences": [fence], "profiles": {},
                "_configDir": home, "toolUpdateCheck": False,
                "auditLog": os.path.join(home, "audit.jsonl")})
            calls = []

            def fake_run(argv, timeout=60, cwd=None):
                calls.append(list(argv))
                return {"exitCode": 0, "timedOut": False,
                        "stdout": "1.5.7", "stderr": "",
                        "durationSec": 0.1}

            env_patch = {"HOME": home, "USERPROFILE": home,
                         "LOCALAPPDATA": local}
            with mock.patch.dict(os.environ, env_patch), \
                    mock.patch.object(comp.shutil, "which",
                                      lambda b: None), \
                    mock.patch.object(comp.Companion, "_run_fixed",
                                      lambda self, argv,
                                      timeout=60, cwd=None, read_only=False, stdin_text=None:
                                          fake_run(argv)):
                detected = companion.tool_detect("jadx")
                out = companion.cmd_tools(
                    {"action": "run", "tool": "jadx",
                     "targets": [sample]})
            self.assertTrue(detected["verified"], detected)
            self.assertEqual(detected["path"], cli)
            self.assertEqual(out["exitCode"], 0)
            # Last call is the run itself, on the verified path.
            self.assertEqual(calls[-1][0], cli)
            self.assertIn(sample, calls[-1])

    def test_companion_install_ghidra_prebuilt_never_winget(self):
        with tempfile.TemporaryDirectory() as home:
            fence = os.path.join(home, "fence")
            os.makedirs(fence)
            companion = comp.Companion({
                "fences": [fence], "profiles": {},
                "_configDir": home, "toolUpdateCheck": False,
                "auditLog": os.path.join(home, "audit.jsonl")})
            bat = os.path.join(home, ".inspecto-wand", "tools",
                               "ghidra", "ghidra_12.2_PUBLIC",
                               "support", "analyzeHeadless.bat")

            def fake_prebuilt(name, log=lambda m: None, home=None):
                self._touch(bat)
                return True, bat

            def fake_run(argv, timeout=60, cwd=None):
                self.assertNotIn("winget", argv)
                return {"exitCode": 1, "timedOut": False,
                        "stdout": "Usage: analyzeHeadless <p>",
                        "stderr": "", "durationSec": 0.1}

            with mock.patch.dict(os.environ,
                                 {"HOME": home,
                                  "USERPROFILE": home}), \
                    mock.patch.object(wi, "install_prebuilt",
                                      fake_prebuilt), \
                    mock.patch.object(comp.Companion, "_run_fixed",
                                      lambda self, argv,
                                      timeout=60, cwd=None, read_only=False, stdin_text=None:
                                          fake_run(argv)):
                out = companion.cmd_tools(
                    {"action": "install", "tool": "ghidra"})
            self.assertEqual(out["installer"], "prebuilt")
            self.assertTrue(out["installed"], out)
            self.assertEqual(out["path"], bat)


class DannyLog20261214Late(unittest.TestCase):
    """Second log same day: 26/28 verified, ghidra probe exit 1
    (only jadx's JRE 11 on the box, Ghidra 12.2 needs JDK 25+) and
    binwalk probe exit None (extensionless Python script in
    Scripts, no binwalk.exe - CreateProcess cannot start it)."""

    def _touch(self, path, data=b"fake"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_parse_java_major(self):
        self.assertEqual(comp.parse_java_major(
            'openjdk version "21.0.5" 2024-10-15'), 21)
        self.assertEqual(comp.parse_java_major(
            'java version "1.8.0_401"'), 8)
        self.assertEqual(comp.parse_java_major(
            'openjdk version "11.0.33.1"'), 11)
        self.assertIsNone(comp.parse_java_major("Usage: x"))

    def test_binwalk_extensionless_script_probes_via_python(self):
        with tempfile.TemporaryDirectory() as home:
            scripts = os.path.join(
                home, "AppData", "Roaming", "Python",
                "Python312", "Scripts")
            script = self._touch(os.path.join(scripts, "binwalk"),
                                 b"#!/usr/bin/env python\n")
            env = {"PATH": "/usr/bin",
                   "APPDATA": os.path.join(home, "AppData",
                                           "Roaming")}
            seen = []

            def probe(argv, timeout=20):
                seen.append(argv)
                # Bare extensionless path = Danny's exit None.
                if argv[0] == script:
                    return None, "executable not found"
                return 0, "binwalk 2.1.0"

            out = wi.probe_tool(
                "binwalk",
                which=lambda b: "/usr/bin/python"
                if b == "python" else None,
                probe_runner=probe, env=env, home=home)
            self.assertTrue(out["verified"], out)
            self.assertEqual(out["path"], script)
            self.assertEqual(seen[0][:2],
                             ["/usr/bin/python", script])
            # Already there: no pip reinstall loop.
            calls = []
            results = wi.ensure_tools(
                ["binwalk"], consent=True,
                runner=lambda argv, timeout=900, on_line=None:
                    calls.append(argv) or (0, "ok"),
                which=lambda b: "/usr/bin/python"
                if b == "python" else None,
                probe_runner=probe, env=dict(env), home=home)
            self.assertEqual(results[0]["status"],
                             "already-installed")
            self.assertEqual(calls, [])

    def test_ghidra_java11_bootstraps_temurin21_then_verifies(self):
        with tempfile.TemporaryDirectory() as home:
            program_files = os.path.join(home, "Program Files")
            jdk21 = os.path.join(program_files, "Eclipse Adoptium",
                                 "jdk-25.0.1.8-hotspot")
            calls = []

            def runner(argv, timeout=900, on_line=None):
                calls.append(argv)
                if argv[-1:] == ["-version"]:
                    if jdk21 in argv[0]:
                        return 0, 'openjdk version "25.0.1"'
                    return 0, 'openjdk version "11.0.33.1"'
                if wi.JDK_WINGET_ID in argv:
                    self._touch(os.path.join(jdk21, "bin",
                                             "java.exe"))
                    return 0, "Successfully installed"
                return 0, "ok"

            def fake_prebuilt(name, log=lambda m: None, home=None):
                bat = self._touch(os.path.join(
                    home, ".inspecto-wand", "tools", "ghidra",
                    "ghidra_12.2_PUBLIC", "support",
                    "analyzeHeadless.bat"))
                return True, bat

            env = {"PATH": "/usr/bin",
                   "ProgramFiles": program_files}
            with mock.patch.object(wi, "install_prebuilt",
                                   fake_prebuilt):
                results = wi.ensure_tools(
                    ["ghidra"], consent=True, runner=runner,
                    which=fake_which({"winget", "java", "python"}),
                    probe_runner=lambda argv, timeout=20: (
                        1, "Usage: analyzeHeadless <project>"),
                    env=env, home=home,
                    registry_reader=lambda: [])
            self.assertEqual(results[0]["status"], "installed",
                             results)
            self.assertTrue(any(wi.JDK_WINGET_ID in c
                                for c in calls), calls)
            self.assertEqual(env.get("JAVA_HOME"), jdk21)

    def test_ghidra_jdk_bootstrap_failure_is_clear(self):
        with tempfile.TemporaryDirectory() as home:
            def runner(argv, timeout=900, on_line=None):
                if argv[-1:] == ["-version"]:
                    return 0, 'openjdk version "11.0.33.1"'
                return 1, "winget boom"

            def fake_prebuilt(name, log=lambda m: None, home=None):
                bat = self._touch(os.path.join(
                    home, ".inspecto-wand", "tools", "ghidra",
                    "support", "analyzeHeadless.bat"))
                return True, bat

            with mock.patch.object(wi, "install_prebuilt",
                                   fake_prebuilt), \
                    mock.patch.object(
                        wi, "install_jdk_prebuilt",
                        lambda home=None, log=lambda m: None,
                        downloader=None, major=25:
                        (False, "JDK download failed: offline")):
                results = wi.ensure_tools(
                    ["ghidra"], consent=True, runner=runner,
                    which=fake_which({"winget", "java"}),
                    probe_runner=lambda argv, timeout=20: (
                        1, "ERROR: JDK 25+ required"),
                    env={"PATH": "/usr/bin"}, home=home,
                    registry_reader=lambda: [])
            self.assertEqual(results[0]["status"], "failed")
            self.assertIn("needs JDK 25+", results[0]["detail"])
            self.assertIn("found Java 11", results[0]["detail"])
            self.assertIn("JDK 25+ required",
                          results[0]["detail"])

    def test_adoptium_prebuilt_jdk_extracts_and_pins(self):
        with tempfile.TemporaryDirectory() as home:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("jdk-25.0.1+8/bin/java.exe", b"MZ")
            payload = buf.getvalue()

            def downloader(url, dest, log=lambda m: None):
                self.assertIn("api.adoptium.net", url)
                with open(dest, "wb") as fh:
                    fh.write(payload)

            ok, dest = wi.install_jdk_prebuilt(
                home=home, downloader=downloader,
                system="Windows", arch="AMD64")
            self.assertTrue(ok, dest)
            self.assertTrue(os.path.isfile(os.path.join(
                dest, "bin", "java.exe")))
            env = {"PATH": "/usr/bin"}
            self.assertEqual(
                comp.find_java_home(25, env=env, home=home), dest)
            comp.refresh_process_path(
                env=env, registry_reader=lambda: [], home=home)
            self.assertEqual(env["JAVA_HOME"], dest)
            self.assertTrue(env["PATH"].startswith(
                os.path.join(dest, "bin")))


class DannyLog20261215(unittest.TestCase):
    """Ghidra 12.2 needs JDK 25 (21 gives the JAVA_HOME warning and
    a 512 MB redownload); PyPI binwalk 2.1.0 is broken
    (binwalk.core missing) and pip loops already-satisfied."""

    def _touch(self, path, data=b"fake"):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_clean_version_never_uses_java_home_warning(self):
        out = wi.clean_version(
            "WARNING: JAVA_HOME environment specifies unsupported "
            "java version: C:\\Program Files\\Eclipse Adoptium\\"
            "jdk-21.0.13.10002-hotspot\n"
            "Usage: analyzeHeadless <project>", "ghidra")
        self.assertEqual(out, "Ghidra analyzeHeadless")

    def test_ghidra_existing_binary_no_redownload_after_jdk25(self):
        with tempfile.TemporaryDirectory() as home:
            bat = self._touch(os.path.join(
                home, ".inspecto-wand", "tools", "ghidra",
                "ghidra_12.2_PUBLIC", "support",
                "analyzeHeadless.bat"))
            program_files = os.path.join(home, "Program Files")
            jdk25 = os.path.join(program_files, "Eclipse Adoptium",
                                 "jdk-25.0.1.8-hotspot")
            calls = []
            state = {"jdk": False}
            def runner(argv, timeout=900, on_line=None):
                calls.append(argv)
                if argv[-1:] == ["-version"]:
                    return 0, ('openjdk version "25.0.1"'
                               if state["jdk"] else
                               'openjdk version "21.0.13"')
                if "EclipseAdoptium.Temurin.25.JDK" in argv:
                    self._touch(os.path.join(jdk25, "bin",
                                             "java.exe"))
                    state["jdk"] = True
                    return 0, "Successfully installed"
                return 0, "ok"
            def probe(argv, timeout=20):
                if state["jdk"]:
                    return 1, ("WARNING: JAVA_HOME environment "
                               "specifies unsupported java "
                               "version: jdk-21.0.13\nUsage: "
                               "analyzeHeadless <project>")
                return 1, "ERROR: JDK 25+ required"
            def forbidden_prebuilt(name, log=lambda m: None,
                                   home=None):
                raise AssertionError("redownloaded Ghidra")
            env = {"PATH": "/usr/bin",
                   "ProgramFiles": program_files}
            with mock.patch.object(wi, "install_prebuilt",
                                   forbidden_prebuilt):
                results = wi.ensure_tools(
                    ["ghidra"], consent=True, runner=runner,
                    which=fake_which({"winget", "java", "python"}),
                    probe_runner=probe, env=env, home=home,
                    registry_reader=lambda: [])
            self.assertEqual(results[0]["status"],
                             "already-installed", results)
            self.assertEqual(results[0]["path"], bat)
            self.assertEqual(results[0]["version"],
                             "Ghidra analyzeHeadless")
            self.assertEqual(env.get("JAVA_HOME"), jdk25)

    def test_binwalk_broken_pypi_replaced_by_binwalk3(self):
        with tempfile.TemporaryDirectory() as home:
            scripts = os.path.join(
                home, "AppData", "Roaming", "Python",
                "Python312", "Scripts")
            script = self._touch(os.path.join(scripts, "binwalk"),
                                 b"#!/usr/bin/env python\n")
            pkg = os.path.join(home, "site-packages", "binwalk")
            bundled = self._touch(os.path.join(
                pkg, "binwalk_bin", "binwalk_windows_x64.exe"),
                b"MZbinwalk3")
            calls = []
            state = {"fixed": False}
            def runner(argv, timeout=900, on_line=None):
                calls.append(argv)
                if argv[1:2] == ["-c"]:
                    return 0, pkg
                if "binwalk3" in argv and "install" in argv:
                    state["fixed"] = True
                return 0, "ok"
            def probe(argv, timeout=20):
                if "binwalk.exe" in argv[0] and state["fixed"]:
                    return 0, "binwalk 3.1.0"
                return 1, ("ModuleNotFoundError: No module "
                           "named 'binwalk.core'")
            env = {"PATH": "/usr/bin",
                   "APPDATA": os.path.join(home, "AppData",
                                           "Roaming")}
            results = wi.ensure_tools(
                ["binwalk"], consent=True, runner=runner,
                which=fake_which({"python"}),
                probe_runner=probe, env=env, home=home,
                registry_reader=lambda: [])
            self.assertEqual(results[0]["status"], "installed",
                             results)
            self.assertTrue(results[0]["path"].endswith(
                os.path.join("tools", "binwalk", "binwalk.exe")))
            self.assertEqual(results[0]["version"], "binwalk 3.1.0")
            flat = [" ".join(c) for c in calls]
            self.assertTrue(any(
                "pip uninstall -y binwalk binwalk3" in c
                for c in flat), flat)
            self.assertTrue(any(
                "--force-reinstall" in c and "--no-cache-dir" in c
                and c.endswith("binwalk3") for c in flat), flat)
            self.assertFalse(any(c.endswith(" binwalk")
                                 and "install" in c for c in flat))


class EmergencyStopInstaller(unittest.TestCase):
    """Emergency stop reaches GUI/companion installer processes
    through the shared registry; the next run is allowed (no
    latch)."""

    def test_default_runner_stopped_then_allowed(self):
        import threading
        import time
        registry = comp.shared_process_registry()
        outcome = {}

        def run():
            outcome["rc"], outcome["tail"] = wi.default_runner(
                [PY, "-c", "import time; time.sleep(30)"],
                timeout=60)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        deadline = time.time() + 10
        while registry.active_count() < 1:
            if time.time() > deadline:
                self.fail("installer never registered")
            time.sleep(0.02)
        stopped = registry.stop_all()
        self.assertGreaterEqual(stopped["stopped"], 1)
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertIsNone(outcome["rc"])
        self.assertIn("emergency stop", outcome["tail"])
        rc, tail = wi.default_runner(
            [PY, "-c", "print('installer-ready')"], timeout=30)
        self.assertEqual(rc, 0)
        self.assertIn("installer-ready", tail)

    def test_ensure_tools_scope_stopped_spawns_nothing(self):
        registry = comp.shared_process_registry()
        calls = []

        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
            return 0, "ok"

        with registry.scope():
            registry.stop_all()
            results = wi.ensure_tools(
                ["httpx"], consent=True, runner=runner,
                probe_runner=runner)
        self.assertEqual(results[0]["status"], "stopped")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
