#!/usr/bin/env python3
"""Inspecto Wand self-install + monitoring helpers (stdlib only).

Pure, testable logic used by the setup/monitor GUI:
- detect red-team tools, install the missing ones through winget/choco/go
  recipes from TOOL_PROFILES, only with explicit owner consent;
- tail and summarize the companion audit log for the live monitor view;
- galaxy-gem animation frame math for the GUI header.

Installer rules (3.8.5, after the "no-installer (needs go on PATH)"
screenshot): Go is bootstrapped via winget, choco as fallback, BEFORE
any go-only tool is judged; PATH is refreshed in-process from the
Windows registry plus GOPATH/bin + ~/go/bin before and after every
install, so a tool installed seconds ago is found in the same session
(no close/reopen dance); a tool is reported installed only after its
version probe actually runs; every other outcome is failed/no-installer
with the concrete reason. Installer output streams line by line to the
GUI log through the progress callback.

No silent heavy installs: ensure_tools() refuses to run any installer
unless consent=True, which the GUI only passes when the owner ticked
the consent box and pressed Install.
"""
import inspect
import json
import math
import os
import shutil
import subprocess
import threading

from inspecto_companion import (GO_BOOTSTRAP_RECIPES, TOOL_PROFILES,
                                go_bin_dirs, refresh_process_path)

# Tools the GUI offers for one-click self-install, in display order.
GUI_TOOLS = ["nuclei", "httpx", "subfinder", "katana", "ffuf", "dalfox",
             "naabu", "interactsh-client"]

# Back-compat name: the winget Go bootstrap argv.
GO_BOOTSTRAP = dict(GO_BOOTSTRAP_RECIPES)["winget"]


def detect_tool(name, which=shutil.which):
    """Cheap presence check (PATH only, no probe)."""
    profile = TOOL_PROFILES[name]
    path = which(profile["binary"])
    return {"tool": name, "binary": profile["binary"],
            "installed": bool(path), "found": bool(path), "path": path,
            "installers": sorted(profile["install"].keys()),
            "rateDefault": profile.get("rateDefault"),
            "rateMax": profile.get("rateMax")}


def probe_tool(name, which=shutil.which, probe_runner=None):
    """Presence + proof the binary runs: version probe must exit 0."""
    profile = TOOL_PROFILES[name]
    path = which(profile["binary"])
    result = {"tool": name, "binary": profile["binary"],
              "found": bool(path), "path": path, "verified": False,
              "installed": False, "version": None, "probeExitCode": None,
              "installers": sorted(profile["install"].keys()),
              "rateDefault": profile.get("rateDefault"),
              "rateMax": profile.get("rateMax")}
    if not path:
        return result
    runner = probe_runner or default_runner
    rc, output = runner(profile["versionArgv"], timeout=20)
    result["probeExitCode"] = rc
    if rc == 0:
        result["verified"] = True
        result["installed"] = True
        text = str(output or "").strip()
        result["version"] = text.splitlines()[0][:120] if text else None
    return result


def choose_installer(name, which=shutil.which):
    """First usable installer for a tool: winget, then choco, then go."""
    recipes = TOOL_PROFILES[name]["install"]
    for cand in ("winget", "choco", "go"):
        if cand in recipes and which(cand):
            return cand
    return None


def default_runner(argv, timeout=900, on_line=None):
    """Run an installer argv, streaming output lines to on_line as they
    arrive. Returns (returncode, output tail). Returncode is None when
    the executable is missing or the run timed out."""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                errors="replace", bufsize=1)
    except FileNotFoundError:
        return None, "executable not found: " + argv[0]
    except OSError as exc:
        return None, "could not start %s: %s" % (argv[0], exc)
    timed_out = []

    def kill():
        timed_out.append(True)
        try:
            proc.kill()
        except OSError:
            pass

    timer = threading.Timer(timeout, kill)
    timer.daemon = True
    timer.start()
    lines = []
    try:
        for line in proc.stdout:
            line = line.rstrip("\r\n")
            lines.append(line)
            if on_line and line.strip():
                on_line(line)
        proc.wait()
    finally:
        timer.cancel()
        if proc.stdout:
            proc.stdout.close()
    tail = "\n".join(lines).strip()[-500:]
    if timed_out:
        return None, ("installer timed out after %ss\n%s"
                      % (timeout, tail)).strip()[-500:]
    return proc.returncode, tail


def _call_runner(runner, argv, on_line):
    """Call runner with on_line only when it accepts it (test fakes
    with the old (argv, timeout) shape keep working)."""
    try:
        params = inspect.signature(runner).parameters
    except (TypeError, ValueError):
        params = {}
    if "on_line" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD
            for p in params.values()):
        return runner(argv, on_line=on_line)
    return runner(argv)


def ensure_tools(names, consent, runner=default_runner, which=shutil.which,
                 progress=None, probe_runner=None, registry_reader=None,
                 env=None, sep=None, home=None):
    """Install missing tools. Returns one result dict per tool, in
    input order.

    Statuses: already-installed (found + version probe passed, skipped),
    installed (installed + probe passed), failed (with reason in
    detail), no-installer (no winget/choco/go usable and Go bootstrap
    impossible), consent-required (nothing ran), unknown-tool.
    There is deliberately no "needs-restart" anymore: PATH is refreshed
    from the registry in-process, so success is proven in-session or
    the failure says exactly what is still missing.
    """
    env = os.environ if env is None else env
    names = list(names or [])

    def log(tool, message):
        if progress:
            progress(tool, message)

    def refresh():
        return refresh_process_path(env=env,
                                    registry_reader=registry_reader,
                                    sep=sep, home=home)

    def probe(name):
        return probe_tool(name, which=which, probe_runner=probe_runner)

    known = [n for n in names if n in TOOL_PROFILES]
    if not consent or not known:
        return [{"tool": n,
                 "status": "unknown-tool" if n not in TOOL_PROFILES
                 else "consent-required"} for n in names]

    refresh()
    log("PATH", "refreshed from registry + go bin dirs (%s)"
        % ", ".join(go_bin_dirs(env, home=home)))
    before = {n: probe(n) for n in known}

    # Bootstrap Go once, up front, when a selected tool needs it and
    # has no usable winget/choco recipe. winget first, choco fallback;
    # refresh PATH after each attempt and re-check with fresh eyes.
    needs_go = [n for n in known
                if not before[n]["verified"]
                and "go" in TOOL_PROFILES[n]["install"]
                and choose_installer(n, which) in (None, "go")]
    bootstrap_error = None
    if needs_go and not which("go"):
        managers = [m for m, _argv in GO_BOOTSTRAP_RECIPES if which(m)]
        if not managers:
            bootstrap_error = (
                "Go is not on PATH and neither winget nor choco is "
                "available to bootstrap it; install Go from go.dev, "
                "then press Install again")
            log("go", bootstrap_error)
        for manager, argv in GO_BOOTSTRAP_RECIPES:
            if not which(manager):
                continue
            log("go", "installing Go via %s (needed for %s)"
                % (manager, ", ".join(needs_go)))
            log("go", "$ " + " ".join(argv))
            rc, tail = _call_runner(
                runner, argv, lambda line: log("go", line))
            refresh()
            if which("go"):
                log("go", "Go ready at %s" % which("go"))
                bootstrap_error = None
                break
            bootstrap_error = (
                "Go bootstrap via %s exited %s and go is still not on "
                "PATH after a registry refresh: %s"
                % (manager, rc, tail or "no output"))
            log("go", bootstrap_error)

    results = []
    for name in names:
        if name not in TOOL_PROFILES:
            results.append({"tool": name, "status": "unknown-tool"})
            continue
        state = before[name]
        if state["verified"]:
            results.append({"tool": name, "status": "already-installed",
                            "path": state["path"],
                            "version": state["version"]})
            log(name, "already installed and verified (%s)"
                % (state["version"] or state["path"]))
            continue
        if state["found"]:
            log(name, "binary found at %s but version probe exited %s; "
                      "reinstalling" % (state["path"],
                                        state["probeExitCode"]))
        installer = choose_installer(name, which)
        if installer is None:
            if "go" in TOOL_PROFILES[name]["install"] and bootstrap_error:
                results.append({"tool": name, "status": "failed",
                                "detail": bootstrap_error})
            else:
                results.append({
                    "tool": name, "status": "no-installer",
                    "detail": "needs one of: %s on PATH (install Go "
                              "from go.dev or enable winget/choco, "
                              "then retry)"
                              % ", ".join(sorted(
                                  TOOL_PROFILES[name]["install"]))})
            log(name, "%s: %s" % (results[-1]["status"],
                                  results[-1]["detail"]))
            continue
        argv = TOOL_PROFILES[name]["install"][installer]
        log(name, "installing via %s" % installer)
        log(name, "$ " + " ".join(argv))
        rc, tail = _call_runner(
            runner, argv, lambda line, n=name: log(n, line))
        refresh()
        after = probe(name)
        if after["verified"]:
            result = {"tool": name, "status": "installed",
                      "installer": installer, "path": after["path"],
                      "version": after["version"]}
            if rc not in (0, None):
                result["detail"] = ("installer exited %s but the "
                                    "binary verified" % rc)
            results.append(result)
            log(name, "installed and verified (%s)"
                % (after["version"] or after["path"]))
        elif after["found"]:
            detail = ("binary found at %s but its version probe "
                      "exited %s" % (after["path"],
                                     after["probeExitCode"]))
            results.append({"tool": name, "status": "failed",
                            "installer": installer, "detail": detail})
            log(name, "failed: " + detail)
        elif rc == 0:
            detail = ("installer exited 0 but %s is still not on PATH "
                      "after a registry refresh (go bin dirs checked: "
                      "%s)%s"
                      % (TOOL_PROFILES[name]["binary"],
                         ", ".join(go_bin_dirs(env, home=home)),
                         (": " + tail) if tail else ""))
            results.append({"tool": name, "status": "failed",
                            "installer": installer, "detail": detail})
            log(name, "failed: " + detail)
        else:
            detail = tail or "installer exited %s" % rc
            results.append({"tool": name, "status": "failed",
                            "installer": installer, "detail": detail})
            log(name, "failed: " + detail)
    return results


def install_summary(results):
    """One honest line for the GUI: counts + which tools failed."""
    rows = list(results or [])
    installed = [r["tool"] for r in rows if r.get("status") == "installed"]
    already = [r["tool"] for r in rows
               if r.get("status") == "already-installed"]
    failed = [r["tool"] for r in rows
              if r.get("status") not in ("installed", "already-installed")]
    parts = []
    if installed:
        parts.append("%d installed" % len(installed))
    if already:
        parts.append("%d already there" % len(already))
    if failed:
        parts.append("%d failed: %s" % (len(failed), ", ".join(failed)))
    return " - ".join(parts) if parts else "nothing to do"


# --------------------------------------------------------------------------
# Audit log tail + summary for the monitor view
# --------------------------------------------------------------------------
def audit_tail(path, limit=200):
    """Last `limit` audit records, oldest first. Tolerant of bad lines."""
    if not path or not os.path.exists(path):
        return []
    records = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    records.append(rec)
    except OSError:
        return []
    return records[-limit:]


def summarize_audit(records, last_n=8):
    """Chips + totals for the monitor: recent commands with ok/fail,
    finding count, last recon budget spend."""
    records = list(records or [])
    chips = []
    for rec in records[-last_n:]:
        label = (rec.get("tool") or rec.get("profile")
                 or rec.get("kind") or rec.get("action") or "job")
        code = rec.get("exitCode")
        chips.append({"label": str(label),
                      "ok": code in (0, None) and not rec.get("timedOut"),
                      "exitCode": code, "ts": rec.get("ts")})
    stamps = [r["ts"] for r in records if isinstance(r.get("ts"),
                                                    (int, float))]
    ok_count = sum(1 for r in records
                   if r.get("exitCode") in (0, None)
                   and not r.get("timedOut"))
    # Recon summary records repeat their tool runs' findings; count
    # each finding once, from the tool run that produced it.
    findings = sum(r["findingCount"] for r in records
                   if r.get("kind") != "recon"
                   and isinstance(r.get("findingCount"), (int, float)))
    recon = [r for r in records if r.get("kind") == "recon"]
    last_recon = None
    if recon:
        rec = recon[-1]
        last_recon = {"preset": rec.get("preset"),
                      "spent": rec.get("spent"),
                      "eventBudget": rec.get("eventBudget"),
                      "findingCount": rec.get("findingCount"),
                      "ts": rec.get("ts")}
    return {"total": len(records), "chips": chips,
            "okCount": ok_count, "failCount": len(records) - ok_count,
            "findings": int(findings), "reconRuns": len(recon),
            "lastRecon": last_recon,
            "firstTs": min(stamps) if stamps else None,
            "lastTs": max(stamps) if stamps else None}


def load_cron_entries(config_path):
    """Scheduled jobs the companion persists next to its config
    (inspecto-cron.json). [] when absent or unreadable."""
    if not config_path:
        return []
    path = os.path.join(os.path.dirname(os.path.abspath(config_path)),
                        "inspecto-cron.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict)] \
        if isinstance(data, list) else []


def format_uptime(seconds):
    seconds = max(0, int(seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return "%dh %02dm" % (hours, minutes)
    if minutes:
        return "%dm %02ds" % (minutes, secs)
    return "%ds" % secs


# --------------------------------------------------------------------------
# Galaxy gem animation math (pure; GUI draws the points)
# --------------------------------------------------------------------------
def gem_spiral_points(angle, cx, cy, radius, arms=3, steps=16):
    """Spiral star points inside the gem: [(x, y, r, bright), ...]."""
    points = []
    for arm in range(arms):
        for step in range(steps):
            t = step / float(steps)
            ang = angle + arm * (2 * math.pi / arms) + t * 2.8
            rad = radius * (0.08 + 0.85 * t)
            x = cx + rad * math.cos(ang)
            y = cy + rad * 0.78 * math.sin(ang)
            points.append((x, y, max(0.6, 2.0 - 1.4 * t), step % 4 == 0))
    return points


def gem_facets(cx, cy, w, h):
    """Faceted gem outline polygons: crown, pavilion, table."""
    top = cy - h / 2
    mid = cy - h * 0.08
    bottom = cy + h / 2
    left, right = cx - w / 2, cx + w / 2
    table_l, table_r = cx - w * 0.26, cx + w * 0.26
    return {
        "outline": [(table_l, top), (table_r, top), (right, mid),
                    (cx, bottom), (left, mid)],
        "table": [(table_l, top), (table_r, top),
                  (cx + w * 0.16, mid), (cx - w * 0.16, mid)],
        "left": [(table_l, top), (cx - w * 0.16, mid), (left, mid)],
        "right": [(table_r, top), (right, mid), (cx + w * 0.16, mid)],
        "pavilion_l": [(left, mid), (cx, bottom), (cx, mid)],
        "pavilion_r": [(right, mid), (cx, mid), (cx, bottom)],
    }
