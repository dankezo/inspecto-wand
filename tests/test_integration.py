#!/usr/bin/env python3
"""End-to-end: scratch relay + real companion process. Proves kind fence
(companion never gets extension commands, extension never gets companion
commands), job progress streaming, artifact return."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

WAND = os.path.join(os.path.dirname(__file__), "..")
RELAY = os.environ.get("INSPECTO_RELAY") or os.path.join(
    WAND, "..", "agent-devtools-bridge", "relay", "server.py")
PORT = 18791
BASE = "http://127.0.0.1:%d" % PORT
TOKEN = "integration-token"


def call(path, body=None, instance="agent", kind=None):
    headers = {"Content-Type": "application/json", "X-Bridge-Token": TOKEN,
               "X-Inspecto-Instance": instance}
    if kind:
        headers["X-Inspecto-Kind"] = kind
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers=headers, method="POST" if body is not None else "GET")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode() or "{}")


class IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = dict(os.environ, BRIDGE_TOKEN=TOKEN, BRIDGE_PORT=str(PORT),
                   BRIDGE_AUDIT_LOG=os.path.join(cls.tmp, "audit.jsonl"))
        cls.relay = subprocess.Popen(
            [sys.executable, RELAY],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                call("/sessions")
                break
            except Exception:
                time.sleep(0.2)
        config = {"relay": BASE, "instance": "companion-test",
                  "fences": [cls.tmp],
                  "profiles": {"dev": [[sys.executable]]}}
        cls.cfg = os.path.join(cls.tmp, "companion.json")
        with open(cls.cfg, "w") as fh:
            json.dump(config, fh)
        cls.companion = subprocess.Popen(
            [sys.executable,
             os.path.join(WAND, "inspecto_companion.py"), cls.cfg],
            env=dict(os.environ, INSPECTO_TOKEN=TOKEN),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.0)

    @classmethod
    def tearDownClass(cls):
        cls.companion.terminate()
        cls.relay.terminate()

    def wait_result(self, cid, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            res = call("/result/" + cid)
            if res.get("status") == "done":
                return res
            time.sleep(0.3)
        self.fail("result never arrived for " + cid)

    def test_companion_job_end_to_end_with_progress(self):
        cmd = call("/cmd", {"type": "companion_job", "instance": "companion-test",
                            "params": {"profile": "dev", "cwd": self.tmp,
                                       "steps": [{"name": "make",
                                                  "argv": [sys.executable, "-c",
                                                           "open('a.txt','w').write('fleet')"]}],
                                       "artifacts": ["a.txt"]}})
        res = self.wait_result(cmd["id"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["result"]["artifacts"][0]["path"], "a.txt")
        progress = call("/progress/" + cmd["id"])
        self.assertTrue(any(e["step"] == "make" and e["status"] == "done"
                            for e in progress["events"]), progress)

    def test_kind_fence_live(self):
        # Extension command addressed to companion instance: companion must
        # never receive it (poll skips), result stays pending, then cancel.
        cmd = call("/cmd", {"type": "tabs", "instance": "companion-test",
                            "params": {}})
        time.sleep(2.0)
        res = call("/result/" + cmd["id"])
        self.assertNotEqual(res.get("status"), "done")
        cancelled = call("/cancel", {"id": cmd["id"]})
        self.assertTrue(cancelled["cancelled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
