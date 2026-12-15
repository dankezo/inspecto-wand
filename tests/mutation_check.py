#!/usr/bin/env python3
"""Mutation spot-check for the Inspecto Wand test floor.

Hand-applies small, behavior-changing mutations to COPIES of
inspecto_companion.py, then runs the companion behavioral suite against
each mutated copy. A mutant is KILLED when the suite goes red and
SURVIVED when it stays green (a test gap). Production files are never
touched. Relay/extension mutants live in the Agent Inspecto repo.

Run:  python3 tests/mutation_check.py
Exit: 0 when every mutant is killed, 1 when any survives, 2 on harness
      error (including a red baseline on an unmutated copy).
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
COMPANION_SRC = os.path.join(ROOT, "inspecto_companion.py")
COMPANION_SUITE = os.path.join(HERE, "test_companion.py")

# (id, suite, old, new, what the mutant breaks)
MUTANTS = [
    ('M-T10', 'companion',
     '        return any(argv[: len(p)] == p for p in prefixes)',
     '        return True',
     'companion allowlist accepts every argv'),
    ('M-T11', 'companion',
     '        return any(real == f or real.startswith(f + os.sep) for f in self.fences)',
     '        return True',
     'companion fence check accepts paths outside the fence'),
    ('M-T17', 'companion',
     '            if mode == "strict":',
     '            if False:',
     'Wand strict scope refusal removed'),
    ('M-T24', 'companion',
     'if corr in host:',
     'if corr not in host:',
     'OAST correlation matches the wrong probes'),
    ('M-T25', 'companion',
     '        scope_warnings = self.scope_check(\n            params, [url, params.get("stateUrl")])',
     '        scope_warnings = []',
     'Wand race scope check removed'),
    ('M-T26', 'companion',
     '        scope_warnings = self.scope_check(\n            params, [base_url, params.get("jsonEndpoint")])',
     '        scope_warnings = []',
     'Wand parser scope check removed'),
    ('M-T27', 'companion',
     '"singlePacket": False,',
     '"singlePacket": True,',
     'race engine falsely claims HTTP/2 single-packet'),
    ('M-W1', 'companion',
     '        return host != base and host.endswith("." + base)',
     '        return host == base or host.endswith("." + base)',
     'Wand scope wildcard starts matching the apex'),
    ('M-W3', 'companion',
     '        verified = bool(path) and probe_ok(profile, probe_code, text if path else "")',
     '        verified = bool(path)',
     'Wand tool_detect calls a broken binary installed'),
    ('M-W4', 'companion',
     '    extra += go_bin_dirs(env, home=home) + known_go_dirs(env)',
     '    extra += []',
     'Wand PATH refresh stops merging go bin dirs'),
    ('M-W2', 'companion',
     '                if match["warning"]:',
     '                if False:',
     'Wand scope_check ignores imported scope config warnings'),
    ('M-C3', 'companion',
     '"queueDepth": len(queued) + len(running),',
     '"queueDepth": 0,',
     'Room 3 heartbeat queueDepth goes back to hardcoded 0'),
    ('M-C7a', 'companion',
     'if dist > max_distance:',
     'if False:',
     'Room 7 recon scope-distance pruning removed'),
    ('M-C7b', 'companion',
     'cost = 1 + node["scopeDistance"] ** 2',
     'cost = 1',
     'Room 7 distance-priced budget flattened'),
    ('M-C7c', 'companion',
     '                        disabled.add(tool)',
     '                        pass',
     'Room 7 failing profile never auto-disables'),
    ('M-C12a', 'companion',
     '            probe = probes.get(hit["label"])',
     '            probe = None',
     'Room 12a local OAST hits never correlate'),
    ('M-U1', 'companion',
     '        if self.config.get("toolUpdateCheck") is False:',
     '        if False:',
     'daily tool-update scan ignores the off toggle'),
    ('M-U2', 'companion',
     '                       or 86400)',
     '                       or 3600)',
     'daily tool-update scan becomes hourly'),
    ('M-C12b', 'companion',
     '_h2_frame(0x1, 0x4, sid, block)',
     '_h2_frame(0x1, 0x5, sid, block)',
     'Room 12b HEADERS stops withholding END_STREAM'),
    ('M-U3', 'companion',
     'return os.path.join(self.require_fence(root), profile)',
     'return os.path.join(self.require_fence(root), "profile-a")',
     'A/B browser profiles share one user-data-dir'),
    ('M-U4', 'companion',
     'checks.append(sha256 == expected)',
     'checks.append(sha256 != expected)',
     'download verify accepts a mismatched hash'),
    ('M-U5', 'companion',
     'fresh = received is not None and received > since',
     'fresh = received is not None and received < since',
     'SMS OTP freshness accepts stale messages'),
    ('M-U6', 'companion',
     'if reveal and fresh and code:',
     'if reveal and code:',
     'SMS OTP reveals a stale code'),
    ('M-E1', 'companion',
     '            self._generation += 1',
     '            pass',
     'Emergency stop stops bumping the generation (queued work '
     'and next job steps run anyway)'),
    ('M-E2', 'companion',
     '        """Compat field only: there is no lock. Always False."""\n'
     '        return False',
     '        """Compat field only: there is no lock. Always False."""\n'
     '        return True',
     'locked compat field reports a lock that does not exist'),
    ('M-P1', 'companion',
     '            if not records:',
     '            if False:',
     'proxy off claims direct while an external gateway runs'),
    ('M-PDCP1', 'companion',
     '                if not refresh_pdcp_api_key():',
     '                if False:',
     'asnmap missing-key onboarding guard removed'),
    ('M-PDCP2', 'companion',
     '["asnmap", "-auth=false", "-json", "-silent", "-duc"]',
     '["asnmap", "-json", "-silent", "-duc"]',
     'asnmap prompts for auth under no-console again'),
]


def run_suite(target_path):
    env = dict(os.environ, INSPECTO_COMPANION=target_path,
               PYTHONPATH=os.path.abspath(ROOT))
    proc = subprocess.run([sys.executable, COMPANION_SUITE], env=env,
                          capture_output=True, text=True, timeout=300)
    tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-4:])
    return proc.returncode, tail


def main():
    tmp = tempfile.mkdtemp(prefix="wand-mutants-")
    results = []
    try:
        copy = os.path.join(tmp, "baseline-inspecto_companion.py")
        shutil.copyfile(COMPANION_SRC, copy)
        code, tail = run_suite(copy)
        print("baseline companion copy: exit=%d" % code)
        if code != 0:
            print(tail)
            print("BASELINE RED - mutation results would be meaningless")
            return 2
        for mid, _suite, old, new, desc in MUTANTS:
            with open(COMPANION_SRC, encoding="utf-8") as f:
                text = f.read()
            if text.count(old) != 1:
                print("%s ERROR: pattern found %d times (want 1): %s"
                      % (mid, text.count(old), old[:60]))
                return 2
            copy = os.path.join(tmp, mid + "-inspecto_companion.py")
            with open(copy, "w", encoding="utf-8") as f:
                f.write(text.replace(old, new))
            code, tail = run_suite(copy)
            killed = code != 0
            results.append((mid, desc, killed))
            print("%s %s - %s" % (mid, "KILLED  " if killed else "SURVIVED", desc))
            if not killed:
                print("       suite stayed green; tail:\n" +
                      "\n".join("       " + l for l in tail.splitlines()))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    killed = sum(1 for r in results if r[2])
    print("")
    print("MUTATION SUMMARY: %d/%d killed, %d survived"
          % (killed, len(results), len(results) - killed))
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
