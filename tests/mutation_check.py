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
     '        verified = bool(path) and probe_code == 0',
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
]


def run_suite(target_path):
    env = dict(os.environ, INSPECTO_COMPANION=target_path)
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
