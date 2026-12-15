#!/usr/bin/env python3
"""Behavioral tests for the Wand GUI pure state helpers.

The helpers live at the top of inspecto_setup.pyw (no tkinter import
at module level), so they load headless through SourceFileLoader.
"""
import importlib.machinery
import importlib.util
import json
import os
import tempfile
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

    def test_missing_detect_only(self):
        self.assertEqual(
            gui.tool_state_label({"installed": False, "found": False,
                                  "installers": []}),
            "missing (detect-only)")


class FormatAge(unittest.TestCase):
    def test_units(self):
        self.assertEqual(gui.format_age(12), "12s")
        self.assertEqual(gui.format_age(180), "3m")
        self.assertEqual(gui.format_age(7200), "2h")
        self.assertEqual(gui.format_age(90000), "1d")
        self.assertEqual(gui.format_age(-5), "0s")




class WindowSize(unittest.TestCase):
    def test_fits_small_screen(self):
        w, h = gui.window_size(1280, 720)
        self.assertLessEqual(w, 1280)
        self.assertLessEqual(h, 720 - 72)

    def test_caps_on_big_screen(self):
        self.assertEqual(gui.window_size(2560, 1440), (640, 860))

    def test_tiny_screen_still_fits(self):
        w, h = gui.window_size(800, 600)
        self.assertLessEqual(h, 600)
        self.assertLessEqual(w, 800)

    def test_garbage_defaults(self):
        w, h = gui.window_size(None, "x")
        self.assertTrue(0 < w <= 1280 and 0 < h <= 800)


class ToolsTabScrollStructure(unittest.TestCase):
    """Regression: 15 tools pushed Install off Danny's screen."""

    def test_scrollable_list_and_pinned_footer(self):
        src = open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                   encoding="utf-8").read()
        self.assertIn("tools_canvas = tk.Canvas", src)
        self.assertIn("tools_scrollbar = tk.Scrollbar", src)
        self.assertIn('tools_footer.pack(side="bottom"', src)
        self.assertIn("tk.Frame(tools_list, bg=CARD", src)
        self.assertIn("tk.Button(install_row, text=\"INSTALL", src)
        self.assertIn("window_size(_sw, _sh)", src)



class UpdateToggles(unittest.TestCase):
    """Daily scan + auto-update choice saved into companion config."""

    def test_build_config_defaults_both_on(self):
        config = gui.build_config("companion-main", "https://r/bridge",
                                  "C:\\work", ["setup"])
        self.assertTrue(config["toolUpdateCheck"])
        self.assertTrue(config["toolAutoUpdate"])
        self.assertEqual(config["toolUpdateIntervalSec"], 86400)

    def test_build_config_explicit_off_is_saved(self):
        config = gui.build_config("companion-main", "https://r/bridge",
                                  "C:\\work", ["setup"],
                                  tool_update_check=False,
                                  tool_auto_update=False)
        self.assertFalse(config["toolUpdateCheck"])
        self.assertFalse(config["toolAutoUpdate"])

    def test_save_update_flags_persists_into_existing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "config.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"instance": "companion-main"}, fh)
            self.assertTrue(gui.save_update_flags(path, True, False))
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["instance"], "companion-main")
            self.assertTrue(saved["toolUpdateCheck"])
            self.assertFalse(saved["toolAutoUpdate"])
            self.assertEqual(saved["toolUpdateIntervalSec"], 86400)

    def test_save_update_flags_without_config_is_honest_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(gui.save_update_flags(
                os.path.join(tmp, "nope.json"), True, True))

    def test_setup_toggles_and_monitor_line_exist(self):
        src = open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                   encoding="utf-8").read()
        self.assertIn("Daily tool update check", src)
        self.assertIn("Auto-update tools", src)
        self.assertIn("save_update_flags(CONFIG_PATH", src)
        self.assertIn("mon_updates", src)
        self.assertIn('text="Check updates"', src)


class VersionNotice(unittest.TestCase):
    """Relay /version-manifest -> Monitor outdated banner, never blocks."""

    def test_outdated_banner_text(self):
        notice = gui.version_notice(
            {"latest": "3.11.0", "wandLatest": "3.11.1",
             "zipUrl": "https://example.com/wand.zip",
             "notes": "Profile + OTP helpers."},
            current="3.10.0")
        self.assertTrue(notice["outdated"])
        self.assertEqual(notice["latest"], "3.11.1")  # wandLatest wins
        self.assertIn("3.10.0 -> 3.11.1", notice["text"])
        self.assertIn("Profile + OTP helpers.", notice["text"])
        self.assertIn("https://example.com/wand.zip", notice["text"])

    def test_current_older_and_garbage_stay_silent(self):
        for manifest in ({"wandLatest": "3.10.0"},
                         {"wandLatest": "3.9.9"},
                         {"wandLatest": "soon"},
                         {}, None, "junk"):
            notice = gui.version_notice(manifest, current="3.10.0")
            self.assertFalse(notice["outdated"], manifest)
            self.assertEqual(notice["text"], "")

    def test_zip_url_scheme_filtered_and_notes_truncated(self):
        notice = gui.version_notice(
            {"latest": "9.0.0", "zipUrl": "javascript:alert(1)",
             "notes": "x" * 500}, current="3.10.0")
        self.assertTrue(notice["outdated"])
        self.assertIsNone(notice["zipUrl"])
        self.assertNotIn("javascript:", notice["text"])
        self.assertLessEqual(len(notice["notes"]), 200)

    def test_fetch_manifest_contract_and_failure_is_none(self):
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return b'{"latest": "3.11.0", "wandLatest": "3.11.0"}'

        def opener(req, timeout=None):
            seen["url"] = req.full_url
            seen["kind"] = req.headers.get("X-inspecto-kind")
            return Resp()
        data = gui.fetch_version_manifest(
            "https://relay.example/bridge/", token="tok",
            opener=opener)
        self.assertEqual(
            seen["url"],
            "https://relay.example/bridge/version-manifest")
        self.assertEqual(data["wandLatest"], "3.11.0")

        def broken(req, timeout=None):
            raise OSError("down")
        self.assertIsNone(gui.fetch_version_manifest(
            "https://relay.example/bridge", opener=broken))
        self.assertIsNone(gui.fetch_version_manifest("", opener=opener))
        self.assertIsNone(gui.version_manifest_url(None))

    def test_monitor_wiring_and_owner_config_preserved(self):
        src = open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                   encoding="utf-8").read()
        self.assertIn("mon_version = label(monitor", src)
        self.assertIn("fetch_version_manifest(relay", src)
        self.assertIn("versionNotice", src)
        merged = gui.preserve_owner_config(
            {"relay": "https://new.example"},
            {"relay": "https://old.example",
             "browserProfiles": {"extensionPath": "C:/ext"},
             "smsOtp": {"url": "https://otp.example/latest"},
             "scopeMode": "warn"})
        self.assertEqual(merged["relay"], "https://new.example")
        self.assertEqual(merged["browserProfiles"]["extensionPath"],
                         "C:/ext")
        self.assertIn("smsOtp", merged)
        self.assertEqual(merged["scopeMode"], "warn")


class GenPrompt(unittest.TestCase):
    """Gen Prompt: live token at generation time, setup fallback."""

    def prompt(self, **kw):
        kw.setdefault("generated_at", "2026-12-14T08:07:00Z")
        return gui.gen_prompt(**kw)

    def test_configured_prompt_contents(self):
        p = self.prompt(relay_url="https://relay.example/bridge",
                        token="tok-OLD-111")
        for marker in ("FULL ACCESS - READ FIRST",
                       "Relay URL: https://relay.example/bridge",
                       "Token: tok-OLD-111",
                       "Browser instance: main",
                       "Wand instance: companion-main",
                       "INSTALLATION", "inspecto-wand",
                       "COMMANDS OVERVIEW", "companion_exec",
                       "run_page_js", "no lock switch", "never log it",
                       "companion_proxy"):
            self.assertIn(marker, p)
        self.assertNotIn("SETUP NEEDED", p)

    def test_token_freshness_env_rotation(self):
        # Token rotated in the live environment between generations:
        # the new prompt carries ONLY the new token.
        saved = {"relay": "https://relay.example/bridge",
                 "instance": "companion-main"}
        first = gui.resolve_gen_inputs(
            "", gui.live_env_token({"INSPECTO_TOKEN": "tok-OLD-111"},
                                   registry_reader=lambda: ""),
            "", "", saved, {})
        p1 = self.prompt(**first)
        self.assertIn("Token: tok-OLD-111", p1)
        second = gui.resolve_gen_inputs(
            "", gui.live_env_token({"INSPECTO_TOKEN": "tok-NEW-222"},
                                   registry_reader=lambda: ""),
            "", "", saved, {})
        p2 = self.prompt(**second)
        self.assertIn("Token: tok-NEW-222", p2)
        self.assertNotIn("tok-OLD-111", p2)

    def test_registry_token_beats_stale_process_env(self):
        # setx does not update running processes: the registry read
        # is the fresh one and must win over a stale environ value.
        token = gui.live_env_token(
            {"INSPECTO_TOKEN": "tok-STALE-000"},
            registry_reader=lambda: "tok-NEW-222")
        self.assertEqual(token, "tok-NEW-222")

    def test_field_token_and_dirty_relay_win(self):
        saved = {"relay": "https://old.example/bridge",
                 "instance": "companion-old"}
        resolved = gui.resolve_gen_inputs(
            "tok-TYPED-333", "tok-NEW-222",
            "https://new.example/bridge", "companion-new",
            saved, {"relay": True, "instance": True})
        self.assertEqual(resolved["token"], "tok-TYPED-333")
        self.assertEqual(resolved["relay_url"],
                         "https://new.example/bridge")
        self.assertEqual(resolved["wand_instance"], "companion-new")

    def test_untouched_fields_take_fresh_saved_config(self):
        # Relay changed on disk while the GUI sat open with the old
        # field value (not dirty): prompt carries the disk value.
        saved = {"relay": "https://fresh.example/bridge",
                 "instance": "companion-fresh"}
        resolved = gui.resolve_gen_inputs(
            "", "tok-NEW-222", "https://old.example/bridge",
            "companion-old", saved, {})
        self.assertEqual(resolved["relay_url"],
                         "https://fresh.example/bridge")
        self.assertEqual(resolved["wand_instance"], "companion-fresh")

    def test_no_relay_no_token_fallback(self):
        p = self.prompt(relay_url="", token="")
        for marker in ("SETUP NEEDED - NO RELAY/TOKEN CONFIGURED YET",
                       "Relay URL: <PASTE_RELAY_URL>",
                       "Token: <PASTE_TOKEN>", "press Generate",
                       "self-host", "press Gen Prompt again",
                       "Do not invent a token"):
            self.assertIn(marker, p)

    def test_partial_fallbacks(self):
        self.assertIn("SETUP NEEDED - NO TOKEN CONFIGURED YET",
                      self.prompt(relay_url="https://r.example/bridge",
                                  token=""))
        self.assertIn("SETUP NEEDED - NO RELAY CONFIGURED YET",
                      self.prompt(relay_url="", token="tok-OLD-111"))

    def test_gui_wiring_and_no_token_logging(self):
        with open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                  encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn('"Gen Prompt"', src)
        self.assertIn("gen_prompt_click", src)
        self.assertIn("live_env_token()", src)
        self.assertIn("load_saved_config()", src)
        self.assertIn("clipboard_append(prompt)", src)
        for line in src.splitlines():
            if "print(" in line:
                self.assertNotIn("token", line.lower())
                self.assertNotIn("prompt", line.lower())


class ToolSelectionPersistence(unittest.TestCase):
    AVAILABLE = ["nuclei", "httpx", "subfinder", "katana", "ffuf"]

    def test_state_path_next_to_companion_config(self):
        path = gui.tools_state_path("/home/owner/.inspecto-companion.json")
        self.assertEqual(
            path, "/home/owner/.inspecto-wand-tools.json")

    def test_roundtrip_restores_exact_selection_in_display_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".inspecto-wand-tools.json")
            self.assertTrue(gui.save_tool_selection(
                path, ["ffuf", "nuclei"], self.AVAILABLE))
            self.assertEqual(
                gui.load_tool_selection(path, self.AVAILABLE),
                ["nuclei", "ffuf"])

    def test_saved_empty_selection_stays_empty_not_default(self):
        # Deselect-all is a real choice: restart must not silently
        # re-tick the default six.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tools.json")
            self.assertTrue(gui.save_tool_selection(
                path, [], self.AVAILABLE))
            self.assertEqual(
                gui.load_tool_selection(path, self.AVAILABLE), [])

    def test_missing_or_corrupt_file_falls_back_to_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.json")
            self.assertEqual(
                gui.load_tool_selection(missing, self.AVAILABLE),
                ["nuclei", "httpx", "subfinder", "katana", "ffuf"])
            corrupt = os.path.join(tmp, "bad.json")
            with open(corrupt, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertEqual(
                gui.load_tool_selection(corrupt, self.AVAILABLE),
                ["nuclei", "httpx", "subfinder", "katana", "ffuf"])

    def test_unknown_and_duplicate_names_dropped_on_save_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tools.json")
            gui.save_tool_selection(
                path, ["httpx", "httpx", "removed-tool"],
                self.AVAILABLE)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), {"selected": ["httpx"]})
            self.assertEqual(
                gui.load_tool_selection(path, self.AVAILABLE), ["httpx"])

    def test_select_all_and_deselect_all_state(self):
        self.assertEqual(
            gui.apply_selection(self.AVAILABLE, True),
            {name: True for name in self.AVAILABLE})
        self.assertEqual(
            gui.apply_selection(self.AVAILABLE, False),
            {name: False for name in self.AVAILABLE})
        self.assertEqual(gui.apply_selection(None, True), {})


class InstallProgressMath(unittest.TestCase):
    def test_percent_counts_finished_tools_only(self):
        # Tool 1 of 3 in flight: 0% - the running tool earns no
        # percent until it finishes (no invented byte progress).
        start = gui.install_progress(3, 0, "nuclei")
        self.assertEqual(start["percent"], 0)
        self.assertEqual(start["current"], 1)
        self.assertEqual(start["label"],
                         "Installing tool 1 of 3: nuclei")
        one = gui.install_progress(3, 1, "httpx")
        self.assertEqual(one["percent"], 33)
        self.assertEqual(one["current"], 2)
        two = gui.install_progress(3, 2, "ffuf")
        self.assertEqual(two["percent"], 66)
        self.assertEqual(two["current"], 3)

    def test_finished_is_exactly_100_and_no_current(self):
        done = gui.install_progress(3, 3)
        self.assertEqual(done["percent"], 100)
        self.assertEqual(done["fraction"], 1.0)
        self.assertIsNone(done["current"])
        self.assertEqual(done["label"], "Finished 3 of 3 tools")

    def test_empty_queue_and_clamping(self):
        empty = gui.install_progress(0, 0)
        self.assertEqual(empty["percent"], 0)
        self.assertIsNone(empty["current"])
        over = gui.install_progress(2, 99)
        self.assertEqual((over["completed"], over["percent"]), (2, 100))
        under = gui.install_progress(2, -5, "nuclei")
        self.assertEqual((under["completed"], under["percent"],
                          under["current"]), (0, 0, 1))

    def test_chip_states_cover_queue_and_installer_results(self):
        self.assertEqual(gui.tool_chip_state("queued"),
                         ("queued", "queued"))
        self.assertEqual(gui.tool_chip_state("installing")[1],
                         "installing")
        for status in ("installed", "already-installed", "done"):
            self.assertEqual(gui.tool_chip_state(status),
                             ("done", "done"), status)
        for status in ("failed", "no-installer", "unknown-tool",
                       "consent-required"):
            self.assertEqual(gui.tool_chip_state(status),
                             ("failed", "failed"), status)

    def test_gui_wiring_select_all_persistence_progress_consent(self):
        with open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                  encoding="utf-8") as fh:
            src = fh.read()
        for marker in ('text="Select all"', 'text="Deselect all"',
                       "load_tool_selection(",
                       "save_tool_selection(",
                       "tools_state_path(CONFIG_PATH)",
                       "install_percent", "install_detail",
                       "pulse_install_bar",
                       '("tools-chip"', '("tools-progress"',
                       "ensure_tools(\n                            [name], consent=True"):
            self.assertIn(marker, src)
        # Consent gate untouched: nothing installs unticked.
        self.assertIn("if not consent_var.get():", src)
        self.assertIn("setup profile consent", src)



class ConnectionTruth(unittest.TestCase):
    """Danny 2026-12-15: Wand said connected, Inspecto saw nothing.
    A stale registry entry must never read as connected."""

    def payload(self, age, awake, kind="companion"):
        return {"wandAwake": awake, "instances": [
            {"instance": "companion-main", "kind": kind,
             "ageSeconds": age, "version": "3.10.0"}]}

    def test_stale_entry_not_connected(self):
        state = gui.connection_state(self.payload(61348, False),
                                     "companion-main")
        self.assertFalse(state["connected"])
        self.assertEqual(state["reason"], "stale-heartbeat")
        self.assertIn("Not connected",
                      gui.connection_diagnostic(state))

    def test_fresh_but_not_awake_not_connected(self):
        state = gui.connection_state(self.payload(3, False),
                                     "companion-main")
        self.assertFalse(state["connected"])
        self.assertEqual(state["reason"], "relay-not-awake")

    def test_fresh_and_awake_connected(self):
        state = gui.connection_state(self.payload(3, True),
                                     "companion-main")
        self.assertTrue(state["connected"])

    def test_missing_and_kind_mismatch(self):
        self.assertEqual(
            gui.connection_state({"wandAwake": False, "instances": []},
                                 "companion-main")["reason"], "not-seen")
        self.assertEqual(
            gui.connection_state(self.payload(3, True, kind="extension"),
                                 "companion-main")["reason"],
            "kind-mismatch")


    def test_diagnostic_fresh_receipt_names_error(self):
        state = gui.connection_state(self.payload(61348, False),
                                     "companion-main")
        text = gui.connection_diagnostic(
            state, status_file={"pid": 42, "lastBeatAt": 1000,
                                "lastError": "401 token rejected"},
            now=1030)
        self.assertIn("401 token rejected", text)
        self.assertIn("pid 42", text)

    def test_diagnostic_stale_receipt_means_never_started(self):
        state = gui.connection_state(self.payload(61348, False),
                                     "companion-main")
        text = gui.connection_diagnostic(
            state, status_file={"pid": 42, "lastBeatAt": 1000,
                                "lastError": "old error"},
            now=1000 + 17 * 3600)
        self.assertIn("No fresh companion startup receipt", text)
        self.assertNotIn("old error", text)

    def test_diagnostic_no_receipt_at_all(self):
        state = gui.connection_state(self.payload(61348, False),
                                     "companion-main")
        text = gui.connection_diagnostic(state, status_file=None)
        self.assertIn("never ran", text)

    def test_windowless_python(self):
        self.assertTrue(gui.windowless_python(
            r"C:\Python312\python.exe", os_name="posix").endswith(
                "python.exe"))

class ConnectTokenFallbackTest(unittest.TestCase):
    """Danny 2026-12-15: blank token field must reuse the saved
    INSPECTO_TOKEN instead of refusing to CONNECT."""

    def test_blank_field_reuses_saved_token(self):
        self.assertEqual(
            gui.resolve_connect_token("", "saved-token"), "saved-token")
        self.assertEqual(
            gui.resolve_connect_token("   ", "saved-token"),
            "saved-token")
        self.assertEqual(
            gui.resolve_connect_token(None, "saved-token"),
            "saved-token")

    def test_pasted_token_wins_over_saved(self):
        self.assertEqual(
            gui.resolve_connect_token(" pasted ", "saved-token"),
            "pasted")

    def test_no_token_anywhere_stays_empty(self):
        self.assertEqual(gui.resolve_connect_token("", ""), "")
        self.assertEqual(gui.resolve_connect_token(None, None), "")

    def test_indicator_masked_no_value_no_length(self):
        text = gui.saved_token_indicator(True)
        self.assertIn("Saved token found", text)
        self.assertIn("********", text)
        self.assertIn("leave blank to reuse", text)
        # Fixed mask: a short and a long saved token read identically
        # because the indicator only ever receives a boolean.
        self.assertNotIn("saved-token", text)
        self.assertIn("No saved token", gui.saved_token_indicator(False))

    def test_connect_wired_to_fallback_and_restart(self):
        with open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                  encoding="utf-8") as fh:
            src = fh.read()
        self.assertIn(
            "resolve_connect_token(token_var.get(), live_env_token())",
            src)
        self.assertIn("saved_token_indicator(bool(live_env_token()))",
                      src)
        self.assertNotIn('say("Paste your token first.", ok=False)',
                         src)


class EmergencyStopNoLock(unittest.TestCase):
    """Danny 2026-12-15 final: Emergency stop = one-shot event;
    there is NO Lock companion toggle/config. A legacy
    INSPECTO-KILL file is ignored and deleted on CONNECT."""

    def _paths(self, tmp):
        return os.path.join(tmp, ".inspecto-companion.json")

    def test_no_lock_config_in_build_or_preserve(self):
        config = gui.build_config("companion-main", "https://r/bridge",
                                  "C:\\work", ["dev"])
        self.assertNotIn("companionLocked", config)
        merged = gui.preserve_owner_config(
            config, {"companionLocked": True,
                     "gatewayDir": "C:/gw",
                     "gateway": {"sshHost": "vm"}})
        self.assertNotIn("companionLocked", merged)
        self.assertEqual(merged["gatewayDir"], "C:/gw")
        self.assertEqual(merged["gateway"], {"sshHost": "vm"})
        for gone in ("lock_ui_state", "set_companion_lock",
                     "save_lock_flag", "apply_lock_on_connect",
                     "explicit_lock_enabled", "companion_locked",
                     "lock_state_label"):
            self.assertFalse(hasattr(gui, gone), gone)

    def test_clear_legacy_lock_deletes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._paths(tmp)
            with open(gui.lock_path(cfg), "w") as fh:
                fh.write("stop")
            self.assertTrue(gui.clear_legacy_lock(cfg))
            self.assertFalse(os.path.exists(gui.lock_path(cfg)))
            self.assertFalse(gui.clear_legacy_lock(cfg))

    def test_install_connect_deletes_legacy_and_replaces_old(self):
        # Real CONNECT path: install() deletes the legacy latch,
        # strips companionLocked, terminates old companions via
        # replace_old_companions BEFORE starting the new one.
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._paths(tmp)
            work = os.path.join(tmp, "work")
            with open(cfg, "w", encoding="utf-8") as fh:
                json.dump({"instance": "companion-main",
                           "companionLocked": True}, fh)
            with open(gui.lock_path(cfg), "w") as fh:
                fh.write("legacy")
            config = gui.build_config(
                "companion-main", "https://r/bridge", work, ["dev"])
            calls = []
            saved = (gui.CONFIG_PATH, gui.replace_old_companions,
                     gui._run_checked, gui.subprocess.Popen)
            try:
                gui.CONFIG_PATH = cfg
                gui.replace_old_companions = lambda *a, **k: (
                    calls.append("replace"),
                    {"survivors": [], "killed": [4242]})[1]
                gui._run_checked = lambda *a, **k: calls.append(
                    "checked")
                gui.subprocess.Popen = lambda *a, **k: calls.append(
                    "popen")
                replaced = gui.install("tok", config, False)
            finally:
                (gui.CONFIG_PATH, gui.replace_old_companions,
                 gui._run_checked, gui.subprocess.Popen) = saved
            self.assertFalse(os.path.exists(gui.lock_path(cfg)))
            with open(cfg, encoding="utf-8") as fh:
                self.assertNotIn("companionLocked", json.load(fh))
            self.assertEqual(replaced["killed"], [4242])
            self.assertEqual(calls[0], "replace")

    def test_install_survivors_fail_explicitly_no_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._paths(tmp)
            work = os.path.join(tmp, "work")
            config = gui.build_config(
                "companion-main", "https://r/bridge", work, ["dev"])
            started = []
            saved = (gui.CONFIG_PATH, gui.replace_old_companions,
                     gui._run_checked, gui.subprocess.Popen)
            try:
                gui.CONFIG_PATH = cfg
                gui.replace_old_companions = lambda *a, **k: {
                    "survivors": [{"pid": 31337}], "killed": []}
                gui._run_checked = lambda *a, **k: started.append(1)
                gui.subprocess.Popen = lambda *a, **k: started.append(1)
                with self.assertRaises(RuntimeError) as ctx:
                    gui.install("tok", config, False)
            finally:
                (gui.CONFIG_PATH, gui.replace_old_companions,
                 gui._run_checked, gui.subprocess.Popen) = saved
            self.assertIn("31337", str(ctx.exception))
            self.assertIn("NOT", str(ctx.exception))
            self.assertEqual(started, [])

    def test_emergency_request_never_creates_latch(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._paths(tmp)
            nonce = gui.request_emergency_stop(cfg, nonce="abc",
                                               now=123.0)
            self.assertEqual(nonce, "abc")
            self.assertTrue(os.path.exists(
                gui.stop_request_path(cfg)))
            self.assertFalse(os.path.exists(gui.lock_path(cfg)))
            with open(gui.stop_ack_path(cfg), "w",
                      encoding="utf-8") as fh:
                json.dump({"nonce": "other"}, fh)
            self.assertIsNone(gui.read_stop_ack(cfg, "abc"))
            with open(gui.stop_ack_path(cfg), "w",
                      encoding="utf-8") as fh:
                json.dump({"nonce": "abc",
                           "stoppedProcesses": 2}, fh)
            self.assertEqual(
                gui.read_stop_ack(cfg, "abc")["stoppedProcesses"], 2)

    def test_emergency_stop_messages(self):
        text, ok = gui.emergency_stop_message(
            {"stoppedProcesses": 2, "queuedCancelled": 1})
        self.assertTrue(ok)
        self.assertIn("stopped 3", text)
        self.assertIn("no lock left on", text)
        text, ok = gui.emergency_stop_message(
            {"stoppedProcesses": 0, "queuedCancelled": 0})
        self.assertTrue(ok)
        self.assertIn("nothing was running", text)
        text, ok = gui.emergency_stop_message(None)
        self.assertFalse(ok)
        self.assertIn("did not confirm", text)

    def test_filenames_match_companion(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "inspecto_companion_gui_check",
            os.path.join(HERE, "..", "inspecto_companion.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(gui.LEGACY_LOCK_FILENAME,
                         mod.LEGACY_LOCK_FILENAME)
        self.assertEqual(gui.STOP_REQUEST_FILENAME,
                         mod.STOP_REQUEST_FILENAME)
        self.assertEqual(gui.STOP_ACK_FILENAME,
                         mod.STOP_ACK_FILENAME)

    def test_stopped_chip_state(self):
        self.assertEqual(gui.tool_chip_state("stopped"),
                         ("stopped", "failed"))


class OldCompanionReplacement(unittest.TestCase):
    """Live 2026-12-15: old 3.8.5 companion kept winning. CONNECT
    disables the old task first, kills every old companion, and
    Connected requires the heartbeat version to match the GUI."""

    def _runner(self, task_json, calls):
        class Out:
            def __init__(self, stdout="", returncode=0):
                self.stdout = stdout
                self.stderr = ""
                self.returncode = returncode

        def runner(argv, timeout=30):
            script = argv[-1]
            calls.append(script)
            if "Get-ScheduledTask" in script:
                return Out(task_json)
            return Out("")
        return runner

    def test_task_points_elsewhere_detection(self):
        expected = [r"C:\Python312\pythonw.exe",
                    r"C:\new\inspecto_companion.py",
                    r"C:\Users\d\.inspecto-companion.json"]
        old = {"exists": True, "execute": r"C:\Python312\pythonw.exe",
               "arguments": r'"D:\old\inspecto_companion.py" '
                            r'"C:\Users\d\.inspecto-companion.json"'}
        self.assertTrue(gui.task_points_elsewhere(old, expected))
        same = {"exists": True,
                "execute": r"C:\Python312\pythonw.exe",
                "arguments": r'"C:\new\inspecto_companion.py" '
                             r'"C:\Users\d\.inspecto-companion.json"'}
        self.assertFalse(gui.task_points_elsewhere(same, expected))
        self.assertFalse(gui.task_points_elsewhere(
            {"exists": False}, expected))
        frozen_old = {"exists": True,
                      "execute": r"D:\old\InspectoWand.exe",
                      "arguments": "--companion cfg"}
        self.assertTrue(gui.task_points_elsewhere(
            frozen_old, [r"C:\new\InspectoWand.exe",
                         "--companion", "cfg"]))

    def test_replace_disables_task_before_killing_old(self):
        calls = []
        task_json = json.dumps({
            "exists": True, "state": "Running",
            "execute": r"C:\Python312\pythonw.exe",
            "arguments": r'"D:\old\inspecto_companion.py" cfg',
            "workingDirectory": r"D:\old"})
        procs = [
            {"pid": 777, "name": "pythonw.exe", "commandLine":
             r"pythonw.exe D:\old\inspecto_companion.py cfg"},
            {"pid": 778, "name": "pythonw.exe", "commandLine":
             r"pythonw.exe C:\wand\inspecto_setup.pyw"},
        ]

        def killer(pid):
            calls.append("kill:%d" % pid)
            procs[:] = [p for p in procs if p["pid"] != pid]
            return True

        out = gui.replace_old_companions(
            runner=self._runner(task_json, calls),
            lister=lambda: list(procs), killer=killer,
            os_name="nt",
            expected_command=[r"C:\Python312\pythonw.exe",
                              r"C:\new\inspecto_companion.py",
                              "cfg"])
        self.assertTrue(out["taskPointsElsewhere"])
        self.assertTrue(out["taskDisabled"])
        self.assertEqual(out["killed"], [777])
        self.assertEqual(out["survivors"], [])
        self.assertTrue(out["verified"])
        disable_at = next(i for i, c in enumerate(calls)
                          if "Disable-ScheduledTask" in c)
        kill_at = calls.index("kill:777")
        self.assertLess(disable_at, kill_at,
                        "task must be disabled before killing, "
                        "or restart-on-failure resurrects the old "
                        "companion")
        self.assertEqual([p["pid"] for p in procs], [778])

    def test_register_task_points_at_this_build(self):
        calls = []
        gui.register_scheduled_task(
            [r"C:\new\InspectoWand.exe", "--companion", "cfg"],
            runner=self._runner("{}", calls), os_name="nt")
        script = calls[-1]
        self.assertIn("Register-ScheduledTask", script)
        self.assertIn(r"C:\new\InspectoWand.exe", script)
        self.assertIn("AgentInspectoCompanion", script)

    def test_version_mismatch_never_connected(self):
        payload = {"wandAwake": True, "instances": [
            {"instance": "companion-main", "kind": "companion",
             "ageSeconds": 3, "version": "3.8.5",
             "capabilities": {"killSwitched": True}}]}
        state = gui.connection_state(payload, "companion-main",
                                     expected_version="3.10.0")
        self.assertFalse(state["connected"])
        self.assertEqual(state["reason"], "version-mismatch")
        self.assertIn("3.8.5", state["detail"])
        self.assertIn("3.10.0", state["detail"])
        self.assertIn("killSwitched=true", state["detail"])
        text = gui.connection_diagnostic(state)
        self.assertIn("Not connected", text)
        self.assertIn("version-mismatch", text.replace(
            "not this build", "version-mismatch"))

    def test_killswitched_alone_means_old_build(self):
        payload = {"wandAwake": True, "instances": [
            {"instance": "companion-main", "kind": "companion",
             "ageSeconds": 3, "version": "3.10.0",
             "capabilities": {"killSwitched": True}}]}
        state = gui.connection_state(payload, "companion-main",
                                     expected_version="3.10.0")
        self.assertFalse(state["connected"])
        self.assertEqual(state["reason"], "version-mismatch")

    def test_matching_version_connected(self):
        payload = {"wandAwake": True, "instances": [
            {"instance": "companion-main", "kind": "companion",
             "ageSeconds": 3, "version": "3.10.0",
             "capabilities": {"killSwitched": False,
                              "locked": False}}]}
        state = gui.connection_state(payload, "companion-main",
                                     expected_version="3.10.0")
        self.assertTrue(state["connected"])
        self.assertIn("3.10.0", state["detail"])


class UpdateDowngradeGuard(unittest.TestCase):
    """Update must never downgrade (live bug: 3.10.0 -> stale 3.8.5
    on raw main, because check_update only tested inequality)."""

    def test_parse_version_numeric_only(self):
        self.assertEqual(gui.parse_version("3.10.0"), (3, 10, 0))
        self.assertEqual(gui.parse_version("v3.8.5"), (3, 8, 5))
        for bad in (None, "", "?", "3.10.0-beta", "latest", "3..1"):
            self.assertIsNone(gui.parse_version(bad), bad)

    def test_downgrade_refused_numeric_not_string(self):
        # String compare ranks "3.8.5" above "3.10.0"; numeric must not.
        action, message = gui.update_decision("3.10.0", "3.8.5")
        self.assertEqual(action, "refuse")
        self.assertIn("Already on a newer version (3.10.0)", message)
        self.assertIn("downgrade refused", message)

    def test_equal_refused_as_latest(self):
        action, message = gui.update_decision("3.10.0", "3.10.0")
        self.assertEqual(action, "refuse")
        self.assertIn("Already on the latest version (3.10.0)", message)
        # Trailing-zero equality counts as equal, not newer.
        action, _ = gui.update_decision("3.10", "3.10.0")
        self.assertEqual(action, "refuse")

    def test_newer_available_full_package_only(self):
        action, message = gui.update_decision("3.10.0", "3.11.0")
        self.assertEqual(action, "available")
        self.assertIn("Update available: 3.11.0", message)
        self.assertIn("full Wand package", message)

    def test_unparsable_refused(self):
        for local, remote in (("3.10.0", None), ("3.10.0", "?"),
                              ("?", "3.11.0"), ("3.10.0", "main")):
            action, message = gui.update_decision(local, remote)
            self.assertEqual(action, "refuse", (local, remote))
            self.assertIn("Nothing was changed", message)

    def test_check_update_never_writes_companion(self):
        companion = os.path.join(HERE, "..", "inspecto_companion.py")
        with open(companion, "rb") as fh:
            before = fh.read()
        stale = 'VERSION = "3.8.5"\n'
        message = gui.check_update(source=stale, local="3.10.0")
        self.assertIn("downgrade refused", message)
        newer = 'VERSION = "99.0.0"\n'
        message = gui.check_update(source=newer, local="3.10.0")
        self.assertIn("Update available: 99.0.0", message)
        with open(companion, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertFalse(os.path.exists(companion + ".bak"))


class GuiBuildIdentity(unittest.TestCase):
    """Old GUI must not masquerade as the build on disk (live
    2026-12-15: header said 3.10.0, Update still ran old code)."""

    def _identity(self, stamp, hash_, mtime=1000.0, pid=111):
        return {"gui": True, "pid": pid, "version": "3.10.0",
                "buildStamp": stamp, "sourcePath": "inspecto_setup.pyw",
                "sourceMtime": mtime, "sourceSize": 10,
                "sourceHash": hash_, "startedAt": 1.0}

    def test_header_carries_version_stamp_and_pid(self):
        text = gui.header_build_text(
            self._identity("2026-12-15.3", "abc", pid=4242))
        self.assertIn("Version 3.10.0", text)
        self.assertIn("build 2026-12-15.3", text)
        self.assertIn("GUI pid 4242", text)
        self.assertEqual(gui.local_version(), gui.GUI_VERSION)

    def test_identity_parses_stamp_from_disk_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "inspecto_setup.pyw")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('GUI_VERSION = "9.9.9"\n'
                         'GUI_BUILD_STAMP = "2099-01-02.7"\n')
            identity = gui.gui_identity(path, pid=5)
            self.assertEqual(identity["version"], "9.9.9")
            self.assertEqual(identity["buildStamp"], "2099-01-02.7")
            self.assertTrue(identity["sourceHash"])

    def test_disk_newer_stamp_restarts_even_with_old_mtime(self):
        running = self._identity("2026-12-15.2", "old", mtime=2000)
        disk = self._identity("2026-12-15.3", "new", mtime=1000)
        state = gui.disk_build_state(running, disk)
        self.assertEqual(state["action"], "restart")
        self.assertIn("2026-12-15.3", state["message"])
        self.assertIn("2026-12-15.2", state["message"])

    def test_disk_same_hash_is_none_and_older_is_prompt(self):
        running = self._identity("2026-12-15.3", "same")
        self.assertEqual(gui.disk_build_state(
            running, self._identity("2026-12-15.3", "same"))["action"],
            "none")
        older = self._identity("2026-12-15.2", "older", mtime=9999)
        self.assertEqual(gui.disk_build_state(running, older)["action"],
                         "prompt")

    def test_disk_newer_file_same_stamp_restarts(self):
        running = self._identity("2026-12-15.3", "old", mtime=1000)
        disk = self._identity("2026-12-15.3", "new", mtime=2000)
        self.assertEqual(gui.disk_build_state(running, disk)["action"],
                         "restart")

    def test_lock_same_build_shows_unstamped_replaces(self):
        current = self._identity("2026-12-15.3", "hash", pid=222)
        same = self._identity("2026-12-15.3", "hash", pid=111)
        self.assertEqual(gui.gui_lock_decision(same, current)["action"],
                         "show")
        unstamped = {"pid": 111, "gui": True}
        decision = gui.gui_lock_decision(unstamped, current)
        self.assertEqual(decision["action"], "replace")
        self.assertIn("masquerade", decision["message"])
        older = self._identity("2026-12-15.2", "oldhash", pid=111)
        self.assertEqual(gui.gui_lock_decision(older, current)["action"],
                         "replace")

    def test_lock_newer_owner_is_not_replaced(self):
        current = self._identity("2026-12-15.3", "hash", pid=222)
        newer = self._identity("2026-12-16.1", "newhash", pid=111)
        decision = gui.gui_lock_decision(newer, current)
        self.assertEqual(decision["action"], "show")
        self.assertEqual(decision["reason"], "owner-newer")

    def test_restart_request_round_trip_and_expiry(self):
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            owner = {"pid": 111}
            current = self._identity("2026-12-15.3", "hash", pid=222)
            payload = gui.request_gui_restart(
                owner, current, config_path=cfg, now=1000.0)
            self.assertEqual(payload["targetPid"], 111)
            read = gui.read_gui_restart(cfg, now=1010.0)
            self.assertEqual(read["requestedBuildStamp"],
                             "2026-12-15.3")
            self.assertIsNone(gui.read_gui_restart(cfg, now=2000.0))
            self.assertTrue(gui.clear_gui_restart(cfg))

    def test_terminate_stale_gui_requires_proven_command(self):
        killed = []
        owner = {"pid": 111}
        self.assertFalse(gui.terminate_stale_gui(
            owner, command="pythonw.exe something_else.pyw",
            killer=killed.append))
        self.assertEqual(killed, [])
        self.assertTrue(gui.terminate_stale_gui(
            owner,
            command="pythonw.exe C:\\wand\\inspecto_setup.pyw",
            killer=killed.append))
        self.assertEqual(killed, [111])


class SetupCleanupOldWand(unittest.TestCase):
    """Setup bat preflight: old tasks/GUI/companion gone + verified
    before this build launches (Danny 2026-12-15)."""

    PROCS = [
        {"pid": 101, "name": "pythonw.exe",
         "commandLine": r"pythonw.exe D:\old\inspecto_setup.pyw"},
        {"pid": 102, "name": "pythonw.exe",
         "commandLine": r"pythonw.exe E:\older\inspecto_companion.py cfg"},
        {"pid": 103, "name": "InspectoWand.exe",
         "commandLine": r"C:\old\InspectoWand.exe --monitor"},
        {"pid": 104, "name": "InspectoWand.exe",
         "commandLine": r"C:\old\InspectoWand.exe --companion cfg"},
        {"pid": 105, "name": "code.exe",
         "commandLine": r"code.exe D:\old\inspecto_setup.pyw"},
        {"pid": 106, "name": "pythonw.exe",
         "commandLine": r"pythonw.exe D:\new\inspecto_setup.pyw --cleanup-old"},
    ]

    def test_classifies_gui_companion_and_ignores_mentions(self):
        found = gui.find_wand_processes(self.PROCS)
        self.assertEqual([(p["pid"], p["role"]) for p in found],
                         [(101, "gui"), (102, "companion"),
                          (103, "gui"), (104, "companion")])

    def test_task_classification_never_touches_unrelated(self):
        self.assertTrue(gui.is_wand_scheduled_task(
            {"name": "AgentInspectoCompanion", "execute": "x"}))
        self.assertTrue(gui.is_wand_scheduled_task(
            {"name": "Inspecto helper", "execute": "pythonw.exe",
             "arguments": r"D:\old\inspecto_companion.py"}))
        self.assertFalse(gui.is_wand_scheduled_task(
            {"name": "Inspecto notes backup", "execute": "robocopy.exe",
             "arguments": r"D:\notes E:\backup"}))
        self.assertFalse(gui.is_wand_scheduled_task(
            {"name": "Daily backup", "execute": "pythonw.exe",
             "arguments": r"D:\old\inspecto_companion.py"}))

    def _runner(self, calls, tasks):
        class Out:
            returncode = 0
            stdout = ""
            stderr = ""
        state = {"tasks": list(tasks)}
        def runner(argv):
            script = argv[-1]
            calls.append(script)
            out = Out()
            if "Get-ScheduledTask" in script and "foreach" in script:
                import json as _json
                out.stdout = _json.dumps(state["tasks"])
            elif "Unregister-ScheduledTask" in script:
                state["tasks"] = []
            return out
        return runner

    def test_cleanup_removes_tasks_processes_then_verifies(self):
        calls, killed = [], []
        alive = {p["pid"]: p for p in self.PROCS}
        tasks = [{"name": "AgentInspectoCompanion", "path": "\\",
                  "execute": "pythonw.exe",
                  "arguments": r"D:\old\inspecto_companion.py"}]
        with tempfile.TemporaryDirectory() as folder:
            cfg = os.path.join(folder, "config.json")
            for name in (".inspecto-wand-gui.lock", "INSPECTO-KILL"):
                with open(os.path.join(folder, name), "w") as fh:
                    fh.write("stale")
            result = gui.cleanup_old_wand(
                lister=lambda: list(alive.values()),
                killer=lambda pid: (killed.append(pid),
                                    alive.pop(pid, None), True)[2],
                runner=self._runner(calls, tasks), os_name="nt",
                config_path=cfg, sleep=lambda *_: None)
            self.assertTrue(result["verified"], result)
            self.assertEqual(sorted(killed), [101, 102, 103, 104])
            self.assertEqual(result["tasksRemoved"],
                             ["AgentInspectoCompanion"])
            self.assertEqual(result["survivors"], [])
            self.assertFalse(os.path.exists(
                os.path.join(folder, ".inspecto-wand-gui.lock")))
            self.assertFalse(os.path.exists(
                os.path.join(folder, "INSPECTO-KILL")))
        # Tasks are unregistered before processes are killed, so a
        # restart-on-failure task cannot resurrect the old copy.
        self.assertIn("Unregister-ScheduledTask", calls[1])
        lines = gui.cleanup_old_wand_lines(result)
        self.assertIn("verified: no old Wand", lines[-1])

    def test_cleanup_survivor_is_not_verified(self):
        calls = []
        result = gui.cleanup_old_wand(
            lister=lambda: [self.PROCS[1]],
            killer=lambda pid: False,
            runner=self._runner(calls, []), os_name="nt",
            config_path="/nonexistent/config.json",
            sleep=lambda *_: None)
        self.assertFalse(result["verified"])
        self.assertEqual([p["pid"] for p in result["survivors"]], [102])
        self.assertIn("NOT verified",
                      gui.cleanup_old_wand_lines(result)[-1])

    def test_cleanup_listing_unavailable_is_not_verified(self):
        result = gui.cleanup_old_wand(
            lister=lambda: [], killer=lambda pid: True,
            runner=self._runner([], []), os_name="nt",
            config_path="/nonexistent/config.json",
            sleep=lambda *_: None)
        self.assertFalse(result["verified"])



class PdcpOnboarding(unittest.TestCase):
    def test_missing_key_status_is_clear(self):
        with tempfile.TemporaryDirectory() as home:
            configured, message = gui.pdcp_key_status(
                environ={}, registry_reader=lambda: "", home=home)
        self.assertFalse(configured)
        self.assertIn("free PDCP API key", message)
        self.assertIn("Save & verify", message)

    def test_save_uses_registry_writer_not_argv(self):
        saved = []
        env = {}
        label = gui.save_pdcp_api_key(
            "secret-key", environ=env,
            registry_writer=saved.append)
        self.assertEqual(label, "user environment")
        self.assertEqual(saved, ["secret-key"])
        self.assertEqual(env["PDCP_API_KEY"], "secret-key")
        configured, _ = gui.pdcp_key_status(
            environ={}, registry_reader=lambda: saved[0])
        self.assertTrue(configured)

    def test_verify_key_only_in_child_env(self):
        seen = {}
        class Proc:
            returncode = 0
            stdout = '{"as_number":"AS15169"}\n'
            stderr = ""
        def runner(argv, env):
            seen["argv"] = argv
            seen["env"] = env
            return Proc()
        ok, message = gui.verify_pdcp_api_key(
            "secret-key", runner=runner, binary="asnmap")
        self.assertTrue(ok, message)
        self.assertNotIn("secret-key", " ".join(seen["argv"]))
        self.assertEqual(seen["env"]["PDCP_API_KEY"], "secret-key")
        self.assertIn("-auth=false", seen["argv"])

    def test_tools_card_is_masked_with_free_key_link(self):
        with open(os.path.join(HERE, "..", "inspecto_setup.pyw"),
                  encoding="utf-8") as fh:
            source = fh.read()
        self.assertIn('text="Get free key"', source)
        self.assertIn('text="Save & verify"', source)
        self.assertIn('show="*"', source)
        self.assertIn(gui.PDCP_API_KEY_URL, source)

if __name__ == "__main__":
    unittest.main()

