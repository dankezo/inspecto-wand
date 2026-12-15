#!/usr/bin/env python3
"""Behavioral tests: Wand self-install, monitor helpers, packaging.

Every test can fail: consent gate, skip-installed, installer choice,
honest failure, audit tail/summary, gem math, spec/workflow/bat shape.
"""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

# Isolate HOME: resolution searches ~/go/bin etc., so a real
# nuclei/httpx there would read as already-installed past the
# fake `which` simulations below.
_TEST_HOME = tempfile.mkdtemp(prefix="wand-packaging-home-")
os.environ["HOME"] = _TEST_HOME
os.environ["USERPROFILE"] = _TEST_HOME
os.environ.pop("GOPATH", None)
os.environ.pop("GOBIN", None)
os.environ.pop("LOCALAPPDATA", None)
os.environ.pop("APPDATA", None)

import wand_install as wi  # noqa: E402
wi.install_prebuilt = lambda name, log=lambda m: None, home=None: (False, 'stubbed in tests')


def fake_which(present):
    return lambda name: ("/usr/bin/" + name) if name in present else None


class EnsureTools(unittest.TestCase):
    def test_no_consent_runs_nothing(self):
        calls = []
        results = wi.ensure_tools(
            ["nuclei", "httpx"], consent=False,
            runner=lambda argv, timeout=900: calls.append(argv) or (0, ""),
            which=fake_which({"winget", "go"}))
        self.assertEqual(calls, [])
        self.assertTrue(all(r["status"] == "consent-required"
                            for r in results))

    def test_already_installed_skipped(self):
        calls = []
        results = wi.ensure_tools(
            ["nuclei"], consent=True,
            runner=lambda argv, timeout=900: calls.append(argv) or (0, ""),
            which=fake_which({"nuclei", "winget"}),
            probe_runner=lambda argv, timeout=20: (0, "nuclei v3.0"))
        self.assertEqual(calls, [])
        self.assertEqual(results[0]["status"], "already-installed")

    def test_install_via_winget_then_detected(self):
        present = {"winget"}
        def runner(argv, timeout=900):
            present.add("nuclei")
            return 0, "ok"
        results = wi.ensure_tools(
            ["nuclei"], consent=True, runner=runner,
            which=fake_which(present),
            probe_runner=lambda argv, timeout=20: (0, "nuclei v3.0"))
        self.assertEqual(results[0]["status"], "installed")
        self.assertEqual(results[0]["installer"], "winget")

    def test_installer_failure_is_honest(self):
        results = wi.ensure_tools(
            ["ffuf"], consent=True,
            runner=lambda argv, timeout=900: (1, "boom"),
            which=fake_which({"winget"}))
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("boom", results[0]["detail"])

    def test_no_package_manager_is_failed_with_reason(self):
        # 3.8.7: no winget/choco/go at all is an honest failure that
        # tells the owner to install Go, not a bare "no-installer".
        results = wi.ensure_tools(
            ["subfinder"], consent=True,
            runner=lambda argv, timeout=900: (0, ""),
            which=fake_which(set()),
            probe_runner=lambda argv, timeout=20: (0, "x"))
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("go.dev", results[0]["detail"])

    def test_go_bootstrap_then_installs_same_session(self):
        # httpx only has a go recipe; Go missing, winget present.
        # 3.8.7: bootstrap + registry PATH refresh means httpx installs
        # in the SAME session - no "needs-restart" anymore.
        present = {"winget"}
        calls = []
        def runner(argv, timeout=900):
            calls.append(argv)
            if "GoLang.Go" in argv:
                present.add("go")
            elif argv[:2] == ["go", "install"]:
                present.add("httpx")
            return 0, "ok"
        results = wi.ensure_tools(
            ["httpx"], consent=True, runner=runner,
            which=fake_which(present),
            probe_runner=lambda argv, timeout=20: (0, "httpx v1.0"))
        self.assertEqual(calls[0][3], "GoLang.Go")
        self.assertEqual(results[0]["status"], "installed")

    def test_unknown_tool(self):
        results = wi.ensure_tools(["nope"], consent=True,
                                  which=fake_which(set()))
        self.assertEqual(results[0]["status"], "unknown-tool")


class MonitorHelpers(unittest.TestCase):
    def test_audit_tail_tolerant_and_limited(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl",
                                         delete=False) as fh:
            for i in range(10):
                fh.write(json.dumps({"ts": 1000 + i, "tool": "nuclei",
                                     "exitCode": 0}) + "\n")
            fh.write("not json\n\n")
            path = fh.name
        try:
            records = wi.audit_tail(path, limit=3)
            self.assertEqual(len(records), 3)
            self.assertEqual(records[-1]["ts"], 1009)
        finally:
            os.unlink(path)
        self.assertEqual(wi.audit_tail("/nonexistent/x.jsonl"), [])

    def test_summarize_chips(self):
        records = [{"ts": 1, "tool": "nuclei", "exitCode": 0},
                   {"ts": 2, "profile": "dev", "exitCode": 3},
                   {"ts": 3, "kind": "oast_poll"}]
        summary = wi.summarize_audit(records)
        self.assertEqual(summary["total"], 3)
        self.assertEqual([c["ok"] for c in summary["chips"]],
                         [True, False, True])
        self.assertEqual(summary["lastTs"], 3)

    def test_uptime_format(self):
        self.assertEqual(wi.format_uptime(45), "45s")
        self.assertEqual(wi.format_uptime(125), "2m 05s")
        self.assertEqual(wi.format_uptime(3725), "1h 02m")

    def test_gem_math(self):
        points = wi.gem_spiral_points(0.0, 38, 32, 17)
        self.assertEqual(len(points), 48)
        for x, y, r, _bright in points:
            self.assertLessEqual(abs(x - 38), 17)
            self.assertGreater(r, 0)
        facets = wi.gem_facets(38, 32, 56, 50)
        self.assertEqual(len(facets["outline"]), 5)


class PackagingShape(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
            return fh.read()

    def test_spec_windowed_icon_version(self):
        spec = self.read("inspecto-wand.spec")
        self.assertIn("console=False", spec)
        self.assertIn("wand-gem.ico", spec)
        self.assertIn("version_info.txt", spec)
        self.assertIn('name="InspectoWand"', spec)
        self.assertIn("inspecto_wand.py", spec)

    def test_workflow_windows_release(self):
        wf = self.read(".github/workflows/build-exe.yml")
        self.assertIn("windows-latest", wf)
        self.assertIn("pyinstaller", wf.lower())
        self.assertIn("gh release upload", wf)
        self.assertIn("workflow_dispatch", wf)

    def test_launchers(self):
        setup = self.read("Setup-Inspecto-Wand.bat")
        self.assertIn("python.org/downloads", setup)
        self.assertIn("certifi", setup)
        self.assertIn("inspecto_setup.pyw", setup)
        # Preflight cleanup runs (and must verify) before launch.
        self.assertIn("--cleanup-old", setup)
        self.assertLess(setup.index("--cleanup-old"),
                        setup.index('start "" %PYW%'))
        self.assertIn("NOT verified", setup)
        run = self.read("Run-Inspecto-Wand.bat")
        self.assertIn("--monitor", run)
        self.assertIn("Setup-Inspecto-Wand.bat", run)
        alias = self.read("Cai-Dat-Inspecto.bat")
        self.assertIn("Setup-Inspecto-Wand.bat", alias)

    def test_gui_has_monitor_tools_motion(self):
        gui = self.read("inspecto_setup.pyw")
        # Emergency stop integrated in the balanced action row,
        # never an orphan safety row (Danny screenshot 2026-12-15).
        self.assertIn("(18, 12, 9, 9, 14)", gui)
        self.assertNotIn("safety_row", gui)
        for needle in ("Monitor", "Tools", "ensure_tools", "audit_tail",
                       "gem_spiral_points", "INSPECTO_REDUCED_MOTION",
                       "--monitor"):
            self.assertIn(needle, gui)

    def test_no_console_windows_or_duplicates(self):
        # Danny 2026-12-15: many windows, looks hacked; GUI claimed
        # connected while relay saw a 17h-stale companion.
        run = self.read("Run-Inspecto-Wand.bat")
        self.assertNotIn("/min", run)
        ps1 = self.read("install-windows.ps1")
        self.assertIn("pythonw", ps1)
        self.assertIn("Stop-ScheduledTask", ps1)
        self.assertIn("MultipleInstances IgnoreNew", ps1)
        # CONNECT starts directly with the fresh env; the task is
        # AtLogOn only (stale task env killed the companion silently)
        self.assertNotRegex(ps1, r"(?m)^Start-ScheduledTask")
        self.assertIn("-PassThru", ps1)
        self.assertIn("exited at startup", ps1)
        gui = self.read("inspecto_setup.pyw")
        self.assertIn("connection_state", gui)
        self.assertIn("WM_DELETE_WINDOW", gui)  # close = hide
        self.assertNotIn('events.put(("awake", True))', gui)
        companion = self.read("inspecto_companion.py")
        self.assertIn("CREATE_NO_WINDOW", companion)
        self.assertIn("acquire_single_instance", companion)
        self.assertIn("resolve_token", companion)
        self.assertIn("startup receipt", companion.lower())
        installer = self.read("wand_install.py")
        self.assertIn("hidden_process_kwargs", installer)

    def test_entry_modes(self):
        entry = self.read("inspecto_wand.py")
        for needle in ("--companion", "--monitor", "--version"):
            self.assertIn(needle, entry)


if __name__ == "__main__":
    unittest.main(verbosity=2)
