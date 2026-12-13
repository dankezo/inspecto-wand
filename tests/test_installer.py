#!/usr/bin/env python3
"""Behavioral tests for the 3.8.5 installer fix.

Regression target (owner screenshot): httpx installed, ffuf
"needs-restart", nuclei/subfinder/katana/dalfox/naabu/interactsh-client
"no-installer (needs go on PATH)". Every test here can fail against
the old logic: Go bootstrap winget->choco, registry PATH refresh,
go/bin merge, version-probe verification, honest per-tool failure,
live log streaming.
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

import inspecto_companion as comp  # noqa: E402
import wand_install as wi  # noqa: E402

PY = sys.executable


def fake_which(present):
    return lambda name: ("/usr/bin/" + name) if name in present else None


def ok_probe(argv, timeout=20):
    return 0, argv[0] + " version 1.2.3"


class ScreenshotRegression(unittest.TestCase):
    def test_full_toolset_installs_in_one_session(self):
        present = {"winget"}
        calls = []

        def runner(argv, timeout=900, on_line=None):
            calls.append(argv)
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
                present.add("nuclei" if "Nuclei" in " ".join(argv)
                            else "ffuf")
            return 0, "ok"

        logs = []
        results = wi.ensure_tools(
            wi.GUI_TOOLS, consent=True, runner=runner,
            which=fake_which(present), probe_runner=ok_probe,
            progress=lambda tool, msg: logs.append((tool, msg)),
            env={"PATH": "/usr/bin"}, home="/home/tester")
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
            env={"PATH": "/usr/bin"}, home="/home/tester")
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
                env={"PATH": "/usr/bin"}, home="/home/tester")
        self.assertEqual(results[0]["status"], "no-installer")
        self.assertIn("winget", results[0]["detail"])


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
            env={"PATH": "/usr/bin"}, home="/home/tester")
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
            "_configDir": self.tmp,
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
                                  cwd=None: fake_run_fixed(argv)):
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
