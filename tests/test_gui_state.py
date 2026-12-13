#!/usr/bin/env python3
"""Behavioral tests for the Wand GUI pure state helpers.

The helpers live at the top of inspecto_setup.pyw (no tkinter import
at module level), so they load headless through SourceFileLoader.
"""
import importlib.machinery
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader(
    "inspecto_setup", os.path.join(HERE, "..", "inspecto_setup.pyw"))
_spec = importlib.util.spec_from_loader("inspecto_setup", _loader)
gui = importlib.util.module_from_spec(_spec)
_loader.exec_module(gui)


class ToolsReady(unittest.TestCase):
    def test_counts_installed(self):
        tools = [{"tool": "a", "installed": True},
                 {"tool": "b", "installed": False},
                 {"tool": "c", "installed": True}]
        self.assertEqual(gui.tools_ready(tools), (2, 3))

    def test_empty_and_none(self):
        self.assertEqual(gui.tools_ready([]), (0, 0))
        self.assertEqual(gui.tools_ready(None), (0, 0))


class ActivityBuckets(unittest.TestCase):
    NOW = 1_000_000.0

    def test_buckets_oldest_first(self):
        records = [
            {"ts": self.NOW - 10, "exitCode": 0},       # newest bucket
            {"ts": self.NOW - 20, "exitCode": 1},       # newest, failed
            {"ts": self.NOW - 3500, "exitCode": 0},     # oldest bucket
            {"ts": self.NOW - 7200, "exitCode": 0},     # out of window
            {"ts": "bad", "exitCode": 0},               # ignored
            {"exitCode": 0},                            # ignored
        ]
        buckets = gui.activity_buckets(records, self.NOW)
        self.assertEqual(len(buckets), 12)
        self.assertEqual(buckets[-1], {"ok": 1, "fail": 1})
        self.assertEqual(buckets[0], {"ok": 1, "fail": 0})
        total = sum(b["ok"] + b["fail"] for b in buckets)
        self.assertEqual(total, 3)

    def test_timed_out_counts_as_fail(self):
        buckets = gui.activity_buckets(
            [{"ts": self.NOW - 5, "exitCode": 0, "timedOut": True}],
            self.NOW)
        self.assertEqual(buckets[-1], {"ok": 0, "fail": 1})

    def test_empty(self):
        buckets = gui.activity_buckets([], self.NOW)
        self.assertTrue(all(b == {"ok": 0, "fail": 0} for b in buckets))


class HeartbeatLabel(unittest.TestCase):
    def test_online(self):
        self.assertEqual(gui.heartbeat_label("online (last seen 3s ago)"),
                         ("Online", True))

    def test_unreachable_hides_raw_error(self):
        text, ok = gui.heartbeat_label(
            "relay unreachable: <urlopen error [Errno 111]>")
        self.assertEqual(text, "Unreachable")
        self.assertFalse(ok)
        self.assertNotIn("urlopen", text)

    def test_other_states(self):
        self.assertFalse(gui.heartbeat_label("relay up, Wand not seen yet")[1])
        self.assertFalse(gui.heartbeat_label("no token yet")[1])
        self.assertEqual(gui.heartbeat_label(""), ("Unknown", False))
        self.assertEqual(gui.heartbeat_label(None), ("Unknown", False))


class SetupSteps(unittest.TestCase):
    def test_all_ready(self):
        self.assertEqual(
            gui.setup_steps("tok", "https://relay.example", "C:\\work"),
            [True, True, True])

    def test_missing_token_blocks_ready(self):
        self.assertEqual(
            gui.setup_steps("  ", "https://relay.example", "C:\\work"),
            [False, True, False])

    def test_missing_relay_or_folder(self):
        self.assertEqual(gui.setup_steps("tok", "", "C:\\work"),
                         [True, False, False])
        self.assertEqual(gui.setup_steps("tok", "https://r", " "),
                         [True, False, False])
        self.assertEqual(gui.setup_steps(None, None, None),
                         [False, False, False])


class MonitorSummary(unittest.TestCase):
    NOW = 1_000_000.0

    def test_jobs_findings_last_and_recon(self):
        records = [
            {"ts": self.NOW - 100, "tool": "httpx", "exitCode": 0,
             "findingCount": 5},
            {"ts": self.NOW - 50, "tool": "nuclei", "exitCode": 1,
             "findingCount": 2},
            {"ts": self.NOW - 10, "kind": "recon", "preset": "deep",
             "spent": 120, "eventBudget": 500, "findingCount": 7,
             "exitCode": 0},
            {"ts": self.NOW - 7200, "tool": "katana", "exitCode": 0,
             "findingCount": 100},
        ]
        state = gui.monitor_summary(records, self.NOW)
        self.assertEqual(state["jobsHour"], 3)
        self.assertEqual(state["okHour"], 2)
        self.assertEqual(state["failHour"], 1)
        # Findings counted once (recon summary excluded), all-time.
        self.assertEqual(state["findings"], 107)
        self.assertEqual(state["lastLabel"], "recon")
        self.assertEqual(state["lastAgeSec"], 10)
        self.assertTrue(state["lastOk"])
        self.assertEqual(state["reconRuns"], 1)
        self.assertEqual(state["lastRecon"],
                         {"preset": "deep", "spent": 120,
                          "eventBudget": 500})

    def test_empty(self):
        state = gui.monitor_summary([], self.NOW)
        self.assertEqual(state["jobsHour"], 0)
        self.assertIsNone(state["lastLabel"])
        self.assertIsNone(state["lastRecon"])


class CronSummary(unittest.TestCase):
    NOW = 1_000_000.0

    def test_enabled_next_due_and_last(self):
        entries = [
            {"name": "nightly", "enabled": True, "intervalSec": 3600,
             "lastRunAt": self.NOW - 600,
             "lastResult": {"at": self.NOW - 600, "ok": True}},
            {"name": "off", "enabled": False, "intervalSec": 60,
             "lastRunAt": 0},
            {"name": "due", "enabled": True, "intervalSec": 300,
             "lastRunAt": self.NOW - 900,
             "lastResult": {"at": self.NOW - 900, "ok": False}},
        ]
        summary = gui.cron_summary(entries, self.NOW)
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["enabled"], 2)
        self.assertEqual(summary["nextDueInSec"], -600)
        self.assertEqual(summary["lastName"], "nightly")
        self.assertTrue(summary["lastOk"])

    def test_empty_and_garbage(self):
        self.assertEqual(gui.cron_summary([], self.NOW)["total"], 0)
        self.assertEqual(gui.cron_summary(None, self.NOW)["enabled"], 0)
        self.assertEqual(gui.cron_summary(["junk"], self.NOW)["total"], 0)


class ToolStateLabel(unittest.TestCase):
    def test_verified_shows_version(self):
        self.assertEqual(
            gui.tool_state_label({"installed": True, "verified": True,
                                  "version": "httpx v1.6"}),
            "installed - httpx v1.6")

    def test_found_but_broken(self):
        self.assertEqual(
            gui.tool_state_label({"installed": False, "found": True,
                                  "installers": ["go"]}),
            "found, probe failed")

    def test_missing_lists_installers(self):
        self.assertEqual(
            gui.tool_state_label({"installed": False, "found": False,
                                  "installers": ["go", "winget"]}),
            "missing (via go/winget)")


class FormatAge(unittest.TestCase):
    def test_units(self):
        self.assertEqual(gui.format_age(12), "12s")
        self.assertEqual(gui.format_age(180), "3m")
        self.assertEqual(gui.format_age(7200), "2h")
        self.assertEqual(gui.format_age(90000), "1d")
        self.assertEqual(gui.format_age(-5), "0s")


if __name__ == "__main__":
    unittest.main()
