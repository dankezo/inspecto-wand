#!/usr/bin/env python3
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from fleet import pick_instance, spawn_config  # noqa: E402

INSTANCES = [
    {"instance": "main", "kind": "extension", "ageSeconds": 5, "hung": False,
     "capabilities": {"realSession": True, "costClass": "owner",
                      "geo": "VN", "host": "danny-pc"}},
    {"instance": "companion-main", "kind": "companion", "ageSeconds": 5,
     "hung": False, "capabilities": {"companion": True, "host": "danny-pc"}},
    {"instance": "fleet-1", "kind": "extension", "ageSeconds": 10,
     "hung": False,
     "capabilities": {"realSession": False, "companion": True,
                      "costClass": "cloud", "geo": "US"}},
    {"instance": "fleet-dead", "kind": "extension", "ageSeconds": 9999,
     "hung": False, "capabilities": {"costClass": "free"}},
    {"instance": "fleet-hung", "kind": "extension", "ageSeconds": 3,
     "hung": True, "capabilities": {"costClass": "free"}},
]


class FleetTest(unittest.TestCase):
    def test_clean_work_avoids_owner_machine(self):
        chosen, _ = pick_instance(INSTANCES, {"kind": "extension"})
        self.assertEqual(chosen["instance"], "fleet-1")

    def test_real_session_goes_to_owner(self):
        chosen, _ = pick_instance(INSTANCES, {"realSession": True})
        self.assertEqual(chosen["instance"], "main")

    def test_companion_sibling_counts(self):
        chosen, _ = pick_instance(
            INSTANCES, {"realSession": True, "companion": True})
        self.assertEqual(chosen["instance"], "main")

    def test_geo_filter_and_stale_hung_excluded(self):
        chosen, reasons = pick_instance(INSTANCES, {"geo": "US"})
        self.assertEqual(chosen["instance"], "fleet-1")
        chosen, reasons = pick_instance(INSTANCES, {"geo": "JP"})
        self.assertIsNone(chosen)
        self.assertTrue(any("stale" in r for r in reasons))
        self.assertTrue(any("hung" in r for r in reasons))

    def test_spawn_config_caps_and_no_token_value(self):
        cfg = spawn_config("e2b", "fleet-9", "https://relay.example/bridge",
                           {"ttlMinutes": 9999, "maxCostUsd": 0.5})
        self.assertEqual(cfg["ttlMinutes"], 480)  # hard cap
        self.assertEqual(cfg["maxCostUsd"], 0.5)
        blob = str(cfg)
        self.assertIn("INSPECTO_TOKEN", blob)
        self.assertNotIn("realSession': True", blob)
        self.assertTrue(any("self-terminate" in s or "pkill" in s
                            for s in cfg["launch"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
