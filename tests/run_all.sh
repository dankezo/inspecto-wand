#!/usr/bin/env bash
# Inspecto Wand behavioral test floor - one entry point.
#   bash tests/run_all.sh
# Exit 0 only when every suite passes AND every mutant is killed.
set -u
cd "$(dirname "$0")/.."
OUT="$(mktemp -d)"; status=0
run() {  # name, command...
  local name="$1"; shift
  echo "=== $name ==="
  "$@" > "$OUT/$name.out" 2>&1; local rc=$?
  grep -E "^Ran [0-9]+ tests|^MUTATION SUMMARY" "$OUT/$name.out" || true
  if [ $rc -eq 0 ]; then echo "$name: PASS"; else
    echo "$name: FAIL (full output follows)"; cat "$OUT/$name.out"; status=1; fi
  echo ""
}
run companion python3 tests/test_companion.py
run integration python3 tests/test_integration.py
run fleet python3 tests/test_fleet.py
run packaging python3 tests/test_packaging.py
run installer python3 tests/test_installer.py
run gui_state python3 tests/test_gui_state.py
run mutation python3 tests/mutation_check.py
if [ $status -eq 0 ]; then echo "ALL GREEN - Wand suites pass, all mutants killed.";
else echo "RED - see output above."; fi
rm -rf "$OUT"; exit $status
