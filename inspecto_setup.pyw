#!/usr/bin/env python3
"""Inspecto Wand - setup + live monitor GUI (stdlib tkinter only).

Three tabs:
- Setup: paste token, pick work folder + command profiles, CONNECT.
  Token goes to the INSPECTO_TOKEN user environment variable, never the
  config file. Registers start-with-Windows and starts the companion.
  Emergency stop is one-shot (stops current jobs, leaves no latch).
  There is no Lock companion toggle: a legacy INSPECTO-KILL file is
  ignored and deleted on CONNECT. CONNECT also terminates every old
  companion process (any path/version) and disables/replaces the
  old scheduled task before starting the new companion, and only
  reports Connected when the heartbeat version matches this GUI.
- Monitor: live tail of the companion audit log, relay heartbeat status,
  recent commands as ok/fail chips, tool status, uptime. Refreshes in a
  background thread so the window never freezes.
- Tools: one-click self-install of the red-team tools (nuclei, httpx,
  subfinder, katana, ffuf, dalfox, ...) through winget/choco/go recipes.
  Nothing installs without the owner pressing Install with the setup
  profile ticked.

The header is Wand's mark: a green galaxy gem, animated while Wand is
awake. Animation pauses when the window is minimized and honours the
reduced-motion toggle / INSPECTO_REDUCED_MOTION=1.

Run modes: no args = Setup tab; --monitor = Monitor tab (Run launcher).
Also runs frozen as InspectoWand.exe (PyInstaller) - same code.
"""
import hashlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request

HERE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
EXE_DIR = os.path.dirname(os.path.abspath(sys.executable)) \
    if getattr(sys, "frozen", False) else HERE
CONFIG_PATH = os.path.expanduser("~/.inspecto-companion.json")
# GUI identity is embedded in THIS file, never borrowed from the
# companion on disk. Live 2026-12-15: an old GUI process stayed open
# while the folder was overwritten; its header imported the new
# companion VERSION and showed 3.10.0, but its Update button still
# ran old code ("Updated to 3.8.5"). Version + build stamp + source
# hash identify the running window itself.
GUI_VERSION = "3.10.0"
GUI_BUILD_STAMP = "2026-12-15.7"
GUI_SOURCE_PATH = (os.path.abspath(sys.executable)
                   if getattr(sys, "frozen", False)
                   else os.path.abspath(__file__))
DEFAULT_RELAY = ""  # self-host your relay, e.g. https://your-relay.example.com/bridge
# Version check only. The old one-file overwrite from raw main is
# disabled: it downgraded 3.10.0 to the stale 3.8.5 on main and, even
# when newer, desyncs GUI/installer/protocol from the companion.
UPDATE_URL = ("https://raw.githubusercontent.com/dankezo/inspecto-wand/"
              "main/inspecto_companion.py")
RELEASES_URL = "https://github.com/dankezo/inspecto-wand/releases"
PDCP_API_KEY_URL = "https://cloud.projectdiscovery.io/settings/api-key"
PROFILES = {
    "dev": [["git"], ["python"], ["py"], ["npm", "test"], ["npm", "run"],
            ["node"]],
    "lab": [["docker"], ["wsl"], ["powershell"], ["VBoxManage"]],
    "setup": [["winget"], ["choco"], ["go"], ["python"], ["pip"]],
}
BG = "#0a0f0c"
CARD = "#121a14"
CARD_HI = "#18241b"
GREEN = "#35d46a"
GREEN_DARK = "#1d7a3f"
MINT = "#a7f3d0"
TEXT = "#e8f2ea"
MUTED = "#8fa596"
RED = "#e06c5a"
AMBER = "#e0b45a"


def build_config(instance, relay, work_dir, profile_names,
                 tool_update_check=True, tool_auto_update=True):
    work = work_dir.replace("\\", "/")
    return {
        "relay": relay.rstrip("/"),
        "instance": instance.strip() or "companion-main",
        "fences": [work],
        "auditLog": work + "/companion-audit.jsonl",
        "profiles": {name: PROFILES[name] for name in profile_names
                     if name in PROFILES},
        # Daily tool version scan + owner-consented auto-update.
        "toolUpdateCheck": bool(tool_update_check),
        "toolAutoUpdate": bool(tool_auto_update),
        "toolUpdateIntervalSec": 86400,
    }


# --------------------------------------------------------------------------
# Emergency stop (one-shot) - and NO persistent lock latch.
# Danny 2026-12-15, final order: safeguard lowest, local full
# capability. The Lock companion toggle/config is removed entirely.
# INSPECTO-KILL is a legacy file only: ignored everywhere, deleted
# on CONNECT and on companion startup. Emergency stop stops what
# is running NOW and leaves nothing to turn off. Filenames must
# match inspecto_companion LEGACY/STOP_REQUEST/STOP_ACK_FILENAME.
# --------------------------------------------------------------------------
LEGACY_LOCK_FILENAME = "INSPECTO-KILL"
LOCK_FILENAME = LEGACY_LOCK_FILENAME  # legacy name only
STOP_REQUEST_FILENAME = ".inspecto-wand-stop-request.json"
STOP_ACK_FILENAME = ".inspecto-wand-stop-ack.json"


def _config_dir(config_path=CONFIG_PATH):
    return os.path.dirname(os.path.abspath(str(config_path)))


def lock_path(config_path=CONFIG_PATH):
    """Path of the LEGACY latch file (deleted, never honoured)."""
    return os.path.join(_config_dir(config_path),
                        LEGACY_LOCK_FILENAME)


def stop_request_path(config_path=CONFIG_PATH):
    return os.path.join(_config_dir(config_path),
                        STOP_REQUEST_FILENAME)


def stop_ack_path(config_path=CONFIG_PATH):
    return os.path.join(_config_dir(config_path),
                        STOP_ACK_FILENAME)


def clear_legacy_lock(config_path=CONFIG_PATH):
    """Delete a legacy INSPECTO-KILL file if present (CONNECT
    cleanup). Returns True when a file was removed. Nothing ever
    blocks on this file anymore."""
    try:
        os.remove(lock_path(config_path))
        return True
    except OSError:
        return False


def request_emergency_stop(config_path=CONFIG_PATH, nonce=None,
                           now=None):
    """Ask the companion to stop current work ONCE. Writes only
    the stop-request file - never the lock latch. Returns the
    nonce the companion echoes in its ack."""
    nonce = nonce or "%d-%d" % (int((now or time.time()) * 1000),
                                os.getpid())
    payload = {"nonce": nonce, "requestedAt": now or time.time()}
    path = stop_request_path(config_path)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.replace(tmp, path)
    return nonce


def read_stop_ack(config_path, nonce):
    """The companion's ack for this exact request, or None."""
    try:
        with open(stop_ack_path(config_path), encoding="utf-8") as fh:
            ack = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(ack, dict) or ack.get("nonce") != nonce:
        return None
    return ack


def emergency_stop_message(ack, local_stopped=0):
    """(text, ok) for the status line after an Emergency stop.
    One-shot: confirmed stopped N / nothing running / no companion
    confirmation. Nothing is latched either way."""
    if ack is None:
        return ("Stop requested, but the companion did not "
                "confirm (it may not be running). Nothing is "
                "latched - press CONNECT to start it clean."), False
    if ack.get("stale"):
        return ("That stop request predated this companion, so "
                "nothing was stopped. Ready - no lock left on."), True
    stopped = int(ack.get("stoppedProcesses") or 0) \
        + int(ack.get("queuedCancelled") or 0) \
        + int(local_stopped or 0)
    if stopped:
        text = ("Emergency stop: stopped %d running/queued "
                "job(s). Ready - no lock left on." % stopped)
    else:
        text = ("Emergency stop: nothing was running. "
                "Ready - no lock left on.")
    if ack.get("oastStopped"):
        text += " OAST listener stopped."
    return text, True


def save_update_flags(config_path, tool_update_check, tool_auto_update):
    """Persist the update toggles into an existing saved config the
    moment the owner flips them - no CONNECT press needed. Returns
    True when a config file existed and was updated."""
    try:
        with open(config_path, encoding="utf-8") as fh:
            config = json.load(fh)
    except (OSError, ValueError):
        return False
    if not isinstance(config, dict):
        return False
    config["toolUpdateCheck"] = bool(tool_update_check)
    config["toolAutoUpdate"] = bool(tool_auto_update)
    config.setdefault("toolUpdateIntervalSec", 86400)
    try:
        with open(config_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh, indent=2)
    except OSError:
        return False
    return True


def local_version():
    """Version of the RUNNING GUI code (embedded above).

    Deliberately not imported from inspecto_companion: after an
    unzip-over, that import would dress an old GUI process in the
    new companion's version - the masquerade Danny hit."""
    return GUI_VERSION


def companion_disk_version(path=None):
    """Companion version currently ON DISK, parsed, never imported
    (import caches the copy from process start)."""
    path = path or os.path.join(HERE, "inspecto_companion.py")
    try:
        with open(path, encoding="utf-8") as fh:
            match = re.search(r'VERSION\s*=\s*"([^"]+)"', fh.read())
        return match.group(1) if match else "?"
    except OSError:
        return "?"


def build_stamp_key(stamp):
    """'2026-12-15.3' -> (2026, 12, 15, 3); None if unparsable."""
    match = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})(?:\.(\d+))?",
                         str(stamp or "").strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def gui_identity(path=None, pid=None, started_at=None):
    """Identity of a GUI source/exe file: version + build stamp
    parsed from the file itself, plus mtime/size/sha256. For the
    running process callers pass the identity captured at start;
    re-reading the same path later yields the on-disk identity."""
    path = os.path.abspath(path or GUI_SOURCE_PATH)
    identity = {"gui": True, "pid": pid or os.getpid(),
                "version": GUI_VERSION, "buildStamp": GUI_BUILD_STAMP,
                "sourcePath": path, "sourceMtime": None,
                "sourceSize": None, "sourceHash": None,
                "startedAt": started_at}
    try:
        stat = os.stat(path)
        identity["sourceMtime"] = stat.st_mtime
        identity["sourceSize"] = stat.st_size
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        identity["sourceHash"] = digest.hexdigest()
        if path.endswith(".pyw"):
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            match = re.search(r'GUI_VERSION\s*=\s*"([^"]+)"', text)
            if match:
                identity["version"] = match.group(1)
            match = re.search(r'GUI_BUILD_STAMP\s*=\s*"([^"]+)"', text)
            if match:
                identity["buildStamp"] = match.group(1)
    except OSError:
        pass
    return identity


# Captured once, at process start: what this window actually is,
# even after the folder is overwritten underneath it.
RUNNING_GUI_IDENTITY = gui_identity(started_at=time.time())


def header_build_text(identity=None):
    identity = identity or RUNNING_GUI_IDENTITY
    return ("The hand on this machine. Version %s - build %s - "
            "GUI pid %s" % (identity.get("version") or GUI_VERSION,
                            identity.get("buildStamp")
                            or GUI_BUILD_STAMP,
                            identity.get("pid") or os.getpid()))


def disk_build_state(running=None, disk=None):
    """Compare running GUI identity with the file now on disk.

    action: 'none' (same code), 'restart' (disk is a newer build:
    higher build stamp, or same/unknown stamp but a newer file),
    'prompt' (different code that is not provably newer - never
    auto-restart into a possible downgrade)."""
    running = running or RUNNING_GUI_IDENTITY
    disk = disk if disk is not None else gui_identity(
        running.get("sourcePath") or GUI_SOURCE_PATH,
        pid=running.get("pid"))
    result = {"action": "none", "running": running, "disk": disk,
              "message": ""}
    if not disk.get("sourceHash") or \
            disk["sourceHash"] == running.get("sourceHash"):
        return result
    run_key = build_stamp_key(running.get("buildStamp"))
    disk_key = build_stamp_key(disk.get("buildStamp"))
    newer_stamp = bool(run_key and disk_key and disk_key > run_key)
    newer_file = bool(
        isinstance(disk.get("sourceMtime"), (int, float))
        and isinstance(running.get("sourceMtime"), (int, float))
        and disk["sourceMtime"] > running["sourceMtime"] + 0.001
        and not (run_key and disk_key and disk_key < run_key))
    if newer_stamp or newer_file:
        result["action"] = "restart"
        result["message"] = (
            "A newer Wand build is on disk (build %s; this window "
            "is build %s, GUI pid %s). Restarting the GUI into the "
            "new build - the companion keeps running."
            % (disk.get("buildStamp") or "unknown",
               running.get("buildStamp") or "unknown",
               running.get("pid")))
    else:
        result["action"] = "prompt"
        result["message"] = (
            "The Wand files on disk changed but are not provably "
            "newer (disk build %s; this window is build %s, GUI "
            "pid %s). Close this window and reopen Wand to run "
            "the on-disk build; nothing was auto-restarted."
            % (disk.get("buildStamp") or "unknown",
               running.get("buildStamp") or "unknown",
               running.get("pid")))
    return result


def gui_lock_decision(owner, current=None):
    """Second launch vs the GUI holding the single-instance lock.

    'show' only when the owner is provably the same build (same
    stamp + source hash) or provably newer. An owner with no build
    stamp (pre-stamp GUI) or a different older build is 'replace':
    it must not masquerade as the build just launched."""
    current = current or RUNNING_GUI_IDENTITY
    if not isinstance(owner, dict) or not owner.get("pid"):
        return {"action": "replace", "reason": "owner-unknown",
                "message": "The running Wand window did not "
                           "identify its build; replacing it."}
    owner_key = build_stamp_key(owner.get("buildStamp"))
    current_key = build_stamp_key(current.get("buildStamp"))
    if owner.get("sourceHash") and \
            owner["sourceHash"] == current.get("sourceHash") and \
            owner.get("buildStamp") == current.get("buildStamp"):
        return {"action": "show", "reason": "same-build",
                "message": "Wand build %s is already running "
                           "(GUI pid %s)."
                           % (current.get("buildStamp"),
                              owner.get("pid"))}
    if owner_key and current_key and owner_key > current_key:
        return {"action": "show", "reason": "owner-newer",
                "message": "A newer Wand build (%s, GUI pid %s) is "
                           "already running; this launch is build "
                           "%s and will not replace it."
                           % (owner.get("buildStamp"), owner.get("pid"),
                              current.get("buildStamp"))}
    return {"action": "replace", "reason": "owner-older-or-unstamped",
            "message": "The running Wand window is build %s (GUI "
                       "pid %s); this launch is build %s. "
                       "Replacing the old window so it cannot "
                       "masquerade as the new build."
                       % (owner.get("buildStamp") or "unstamped/old",
                          owner.get("pid"),
                          current.get("buildStamp"))}


def relay_sessions(relay, token, instance):
    req = urllib.request.Request(
        relay.rstrip("/") + "/sessions",
        headers={"X-Bridge-Token": token,
                 "X-Inspecto-Instance": instance,
                 "X-Inspecto-Kind": "companion"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode() or "{}")



# --------------------------------------------------------------------------
# Truthful connection state (Danny 2026-12-15: Wand said connected,
# Inspecto showed nothing). Connected means ALL of: the relay lists
# this instance as kind=companion, its heartbeat is fresh, and the
# relay itself reports wandAwake. A stale registry entry (the relay
# keeps the last-seen record for hours) is NOT connected, and a
# successful install is not connected either - only the heartbeat
# ack proves it.
# --------------------------------------------------------------------------
HEARTBEAT_FRESH_SEC = 45  # companion beats every 15s


def connection_state(data, instance, max_age=HEARTBEAT_FRESH_SEC,
                     expected_version=None):
    """Verdict from a relay /sessions payload. Pure; unit-tested.
    Connected requires a fresh companion heartbeat AND that the
    heartbeating build is THIS GUI's version: live 2026-12-15 an
    old 3.8.5 companion kept answering (killSwitched=true) after
    the new build installed, and a fresh heartbeat alone read as
    Connected. A version mismatch - or a killSwitched/locked
    capability, which new builds never report - is named
    explicitly and never counts as connected."""
    data = data if isinstance(data, dict) else {}
    sessions = data.get("sessions") or data.get("instances") or []
    rows = [r for r in sessions if isinstance(r, dict)]
    mine = [r for r in rows
            if (r.get("instance") or r.get("name")) == instance]
    extension = [r for r in rows if r.get("kind") == "extension"
                 and isinstance(r.get("ageSeconds"), (int, float))
                 and r["ageSeconds"] <= max_age]
    state = {"connected": False, "instance": instance, "ageSeconds": None,
             "wandAwake": bool(data.get("wandAwake")),
             "extensionSeen": bool(extension), "version": None,
             "reason": "not-seen", "detail": ""}
    if not mine:
        state["detail"] = ("Relay answered, but no companion named %r "
                           "has ever checked in." % instance)
        return state
    row = mine[0]
    state["ageSeconds"] = row.get("ageSeconds")
    caps = row.get("capabilities") \
        if isinstance(row.get("capabilities"), dict) else {}
    state["version"] = row.get("version") or caps.get("version")
    expected = expected_version or companion_disk_version()
    state["expectedVersion"] = expected
    state["killSwitched"] = bool(
        row.get("killSwitched") or caps.get("killSwitched")
        or row.get("locked") or caps.get("locked"))
    if row.get("kind") != "companion":
        state["reason"] = "kind-mismatch"
        state["detail"] = ("%r is registered as kind=%r, not companion. "
                           "Pick a different machine name in Setup."
                           % (instance, row.get("kind")))
        return state
    age = row.get("ageSeconds")
    if not isinstance(age, (int, float)) or age > max_age:
        state["reason"] = "stale-heartbeat"
        state["detail"] = ("Companion %r last checked in %s ago - it "
                           "is not running now, whatever this window "
                           "said before." % (instance, format_age(age)
                                             if isinstance(age, (int, float))
                                             else "an unknown time"))
        return state
    if state["killSwitched"] or (
            expected and expected != "?"
            and state["version"] != expected):
        state["reason"] = "version-mismatch"
        state["detail"] = (
            "An OLD companion (version %s%s) is still answering "
            "as %r - this Wand is version %s. Press CONNECT: it "
            "terminates old companion processes and replaces the "
            "scheduled task before starting the new one."
            % (state["version"] or "unknown",
               ", killSwitched=true" if state["killSwitched"]
               else "", instance, expected))
        return state
    if not state["wandAwake"]:
        state["reason"] = "relay-not-awake"
        state["detail"] = ("Heartbeat is fresh but the relay does not "
                           "report wandAwake - relay/instance mismatch.")
        return state
    state["connected"] = True
    state["reason"] = "connected"
    state["detail"] = ("Connected: companion version %s matches "
                       "this Wand, relay heartbeat %ss ago, "
                       "wandAwake=true."
                       % (state["version"], int(age)))
    return state


def connection_diagnostic(state, relay="", status_file=None, now=None):
    """One honest line + the likely fix. Never includes the token.

    The companion startup receipt only counts when fresh: a stale
    receipt means the companion never even started this CONNECT
    (Task Scheduler env, pythonw crash before status), which is a
    different fault from a fresh receipt carrying a real error."""
    if state.get("connected"):
        return state["detail"]
    hints = {
        "not-seen": "Check the token is the same one the Inspecto "
                    "extension uses, and the relay URL matches the "
                    "extension popup exactly.",
        "stale-heartbeat": "Press CONNECT to restart the companion; "
                           "if it stays stale, the token or relay "
                           "URL in Setup does not match the extension.",
        "kind-mismatch": "Rename this machine (e.g. companion-main) "
                         "and CONNECT again.",
        "version-mismatch": "The heartbeating companion is not "
                            "this build. CONNECT replaces it; if "
                            "the mismatch survives CONNECT, an old "
                            "scheduled task or copy is respawning "
                            "it - the detail above names the "
                            "version that is winning.",
        "relay-not-awake": "Re-CONNECT; if it persists, the relay "
                           "URL points at a different relay than the "
                           "extension.",
    }
    text = "Not connected. " + state.get("detail", "")
    hint = hints.get(state.get("reason"))
    if hint:
        text += " " + hint
    if isinstance(status_file, dict):
        beat = status_file.get("lastBeatAt")
        age = None
        if isinstance(beat, (int, float)):
            age = max(0.0, (time.time() if now is None else now) - beat)
        if age is not None and age <= 180 and status_file.get("lastError"):
            text += (" Companion last error (%ss ago, pid %s): %s"
                     % (int(age), status_file.get("pid"),
                        status_file["lastError"]))
        elif age is not None and age > 180:
            text += (" No fresh companion startup receipt (last %s "
                     "ago) - the companion did not start, or died "
                     "before writing status. CONNECT again; if it "
                     "stays stale, the background launch itself is "
                     "failing, not the token."
                     % format_age(age))
        elif status_file.get("lastError"):
            text += " Companion last error: %s" % status_file["lastError"]
    else:
        text += (" No companion startup receipt at all - the "
                 "background companion never ran. CONNECT again; "
                 "if it persists, the launch itself is failing.")
    return text


def gui_lock_path(config_path=CONFIG_PATH):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-gui.lock")


def gui_show_path(config_path=CONFIG_PATH):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-gui.show")


def request_gui_show(config_path=CONFIG_PATH):
    """Second launch: ask the running window to come forward instead
    of opening another one."""
    try:
        with open(gui_show_path(config_path), "w", encoding="utf-8") as fh:
            fh.write(str(time.time()))
        return True
    except OSError:
        return False


def gui_restart_path(config_path=CONFIG_PATH):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-gui.restart.json")


def request_gui_restart(owner, current=None,
                        config_path=CONFIG_PATH, now=None):
    """Ask the running (older) GUI to yield to this launch. New-code
    GUIs poll this in pump(); pre-stamp GUIs ignore it, so the
    launcher then verifies and terminates that exact pid."""
    current = current or RUNNING_GUI_IDENTITY
    payload = {"targetPid": (owner or {}).get("pid"),
               "requesterPid": os.getpid(),
               "requestedBuildStamp": current.get("buildStamp"),
               "requestedHash": current.get("sourceHash"),
               "requestedAt": time.time() if now is None else now}
    try:
        tmp = gui_restart_path(config_path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.replace(tmp, gui_restart_path(config_path))
        return payload
    except OSError:
        return None


def read_gui_restart(config_path=CONFIG_PATH, now=None,
                     max_age=30):
    try:
        with open(gui_restart_path(config_path),
                  encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    at = data.get("requestedAt")
    if not isinstance(at, (int, float)) or \
            (time.time() if now is None else now) - at > max_age:
        return None
    return data


def clear_gui_restart(config_path=CONFIG_PATH):
    try:
        os.remove(gui_restart_path(config_path))
        return True
    except OSError:
        return False


def process_command(pid, runner=None):
    """Command line of a pid, or '' when it cannot be proven."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return ""
    if pid <= 0 or pid == os.getpid():
        return ""
    run = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=10,
        **_hidden_kwargs()))
    try:
        if os.name == "nt":
            proc = run(["powershell", "-NoProfile", "-Command",
                        "(Get-CimInstance Win32_Process -Filter "
                        "\"ProcessId=%d\").CommandLine" % pid])
            return (proc.stdout or "").strip()
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode(
                "utf-8", "replace").strip()
    except Exception:
        return ""


def is_wand_gui_command(command):
    text = str(command or "").lower()
    return ("inspecto_setup.pyw" in text
            or "inspectowand" in text.replace(" ", ""))


def terminate_stale_gui(owner, command=None, runner=None,
                        killer=None):
    """Terminate the lock owner ONLY when its command line proves
    it is a Wand GUI. Returns True when a kill was issued."""
    pid = (owner or {}).get("pid")
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0 or pid == os.getpid():
        return False
    cmd = command if command is not None else process_command(
        pid, runner=runner)
    if not is_wand_gui_command(cmd):
        return False
    try:
        if killer is not None:
            killer(pid)
        elif os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True, text=True, timeout=15,
                           **_hidden_kwargs())
        else:
            import signal
            os.kill(pid, signal.SIGTERM)
        return True
    except Exception:
        return False


def parse_version_tuple(text):
    """'v3.11.0' -> (3, 11, 0); None when unparsable (callers then
    stay silent instead of crying update)."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.(\d+))?",
                         str(text or "").strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def version_manifest_url(relay):
    """Relay contract: GET <relay>/version-manifest ->
    {latest, wandLatest, zipUrl, notes}. None without a relay."""
    relay = str(relay or "").strip().rstrip("/")
    return relay + "/version-manifest" if relay else None


def fetch_version_manifest(relay, token=None, timeout=5, opener=None):
    """Best-effort manifest fetch. Any failure returns None: the
    version notice must never block or break the Monitor."""
    url = version_manifest_url(relay)
    if not url:
        return None
    headers = {"X-Inspecto-Kind": "companion",
               "X-Inspecto-Version": local_version(),
               "Accept": "application/json"}
    if token:
        headers["X-Bridge-Token"] = token
    req = urllib.request.Request(url, headers=headers)
    try:
        open_url = opener or urllib.request.urlopen
        with open_url(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode() or "{}")
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def version_notice(manifest, current=None):
    """Outdated banner state from a relay manifest. wandLatest wins
    over latest; unknown/unparsable versions never warn."""
    current = current or local_version()
    result = {"outdated": False, "current": current, "latest": None,
              "zipUrl": None, "notes": None, "text": ""}
    if not isinstance(manifest, dict):
        return result
    latest = manifest.get("wandLatest") or manifest.get("latest")
    result["latest"] = latest
    zip_url = manifest.get("zipUrl")
    if isinstance(zip_url, str) and zip_url.startswith(
            ("https://", "http://")):
        result["zipUrl"] = zip_url
    notes = manifest.get("notes")
    if isinstance(notes, str) and notes.strip():
        result["notes"] = notes.strip()[:200]
    cur_tuple = parse_version_tuple(current)
    new_tuple = parse_version_tuple(latest)
    if not cur_tuple or not new_tuple or new_tuple <= cur_tuple:
        return result
    result["outdated"] = True
    text = "Update available: Wand %s -> %s." % (current, latest)
    if result["notes"]:
        text += " " + result["notes"]
    if result["zipUrl"]:
        text += " Download: " + result["zipUrl"]
    result["text"] = text
    return result


OWNER_CONFIG_KEYS = ("browserProfiles", "smsOtp", "smsOtpUrl",
                     "otpSmsUrl", "telnyxOtpUrl", "scope", "scopeConfig",
                     "scopeMode", "oastDomain", "gatewayDir",
                     "gateway")


def preserve_owner_config(new_config, old_config):
    """Reconnecting in Setup rewrites the config; owner-added blocks
    (browser profiles, SMS OTP endpoint, scope) must survive it."""
    merged = dict(new_config)
    merged.pop("companionLocked", None)  # lock config removed
    if isinstance(old_config, dict):
        for key in OWNER_CONFIG_KEYS:
            if key not in merged and key in old_config:
                merged[key] = old_config[key]
    return merged


def windowless_python(executable=None, os_name=None):
    """python.exe -> pythonw.exe sibling on Windows, so the
    companion never owns a console window."""
    exe = executable or sys.executable
    if (os_name or os.name) != "nt":
        return exe
    folder, name = os.path.split(exe)
    if name.lower() in ("python.exe", "py.exe"):
        candidate = os.path.join(folder, "pythonw.exe")
        if os.path.exists(candidate):
            return candidate
    return exe


def companion_command(config_path=CONFIG_PATH):
    """How to launch the companion: frozen exe re-invokes itself."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--companion", config_path]
    return [windowless_python(),
            os.path.join(HERE, "inspecto_companion.py"), config_path]


def _hidden_kwargs():
    try:
        from inspecto_companion import hidden_process_kwargs
        return hidden_process_kwargs()
    except Exception:
        return {}


def stop_recorded_companion(config_path=CONFIG_PATH, killer=None):
    """Stop the pid recorded in the companion lock file. Fallback
    only: replace_old_companions (every companion process, any
    path) is the CONNECT path. Returns the pid stopped, or None."""
    try:
        from inspecto_companion import (companion_lock_path,
                                        read_lock_payload)
        payload = read_lock_payload(companion_lock_path(config_path))
    except Exception:
        return None
    pid = (payload or {}).get("pid")
    if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
        return None
    try:
        if killer is not None:
            killer(pid)
        elif os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                           capture_output=True, **_hidden_kwargs())
        else:
            os.kill(pid, 15)
    except OSError:
        return None
    return pid


# --------------------------------------------------------------------------
# Old-companion replacement (live 2026-12-15: companion-main kept
# reporting version 3.8.5 killSwitched=true after Danny installed
# the new final - an old process / scheduled task was winning the
# single-instance lock and the heartbeat). CONNECT/install must:
#   1. disable + stop the scheduled task FIRST, so its
#      restart-on-failure cannot resurrect the old copy;
#   2. terminate ALL companion processes, any path, any version;
#   3. verify none survive (re-list), else fail explicitly and
#      never start/claim the new one;
#   4. register the task pointing at THIS build (or unregister it
#      when autostart is off), then start the new companion;
#   5. report Connected only when the heartbeat version matches
#      this GUI (connection_state enforces it).
# --------------------------------------------------------------------------
TASK_NAME = "AgentInspectoCompanion"


def _ps_runner(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, **_hidden_kwargs())


def _run_powershell(script, runner=None):
    runner = runner or _ps_runner
    return runner(["powershell", "-NoProfile", "-WindowStyle",
                   "Hidden", "-ExecutionPolicy", "Bypass",
                   "-Command", script])


def scheduled_task_state(runner=None, os_name=None):
    """{exists, state, execute, arguments, workingDirectory} for
    the AgentInspectoCompanion task, or exists=False."""
    if (os_name or os.name) != "nt":
        return {"exists": False, "supported": False}
    script = (
        "$t = Get-ScheduledTask -TaskName '%s' "
        "-ErrorAction SilentlyContinue; "
        'if (-not $t) { \'{"exists":false}\' } else { '
        "$a = @($t.Actions)[0]; "
        "[pscustomobject]@{exists=$true; state=[string]$t.State; "
        "execute=[string]$a.Execute; "
        "arguments=[string]$a.Arguments; "
        "workingDirectory=[string]$a.WorkingDirectory} "
        "| ConvertTo-Json -Compress }" % TASK_NAME)
    try:
        out = _run_powershell(script, runner)
        data = json.loads((out.stdout or "").strip() or "{}")
    except Exception:
        return {"exists": False, "supported": True,
                "error": "task query failed"}
    if not isinstance(data, dict):
        return {"exists": False, "supported": True}
    data["supported"] = True
    return data


def _norm_path(value):
    return str(value or "").strip().strip('"').replace(
        "\\", "/").lower()


def task_points_elsewhere(state, expected_command):
    """True when the registered task would launch a different
    companion than this build's command (old folder/exe)."""
    if not state or not state.get("exists"):
        return False
    expected = list(expected_command or [])
    if not expected:
        return True
    if _norm_path(state.get("execute")) != _norm_path(expected[0]):
        return True
    arguments = _norm_path(state.get("arguments"))
    for token in expected[1:]:
        if token == "--companion":
            if "--companion" not in arguments:
                return True
        elif _norm_path(token) not in arguments:
            return True
    return False


def disable_scheduled_task(runner=None, os_name=None):
    """Stop + disable the task so restart-on-failure / AtLogOn
    cannot resurrect an old companion during replacement."""
    if (os_name or os.name) != "nt":
        return False
    script = ("Stop-ScheduledTask -TaskName '%s' "
              "-ErrorAction SilentlyContinue; "
              "Disable-ScheduledTask -TaskName '%s' "
              "-ErrorAction SilentlyContinue | Out-Null"
              % (TASK_NAME, TASK_NAME))
    try:
        _run_powershell(script, runner)
        return True
    except Exception:
        return False


def unregister_scheduled_task(runner=None, os_name=None):
    if (os_name or os.name) != "nt":
        return False
    script = ("Unregister-ScheduledTask -TaskName '%s' "
              "-Confirm:$false -ErrorAction SilentlyContinue"
              % TASK_NAME)
    try:
        _run_powershell(script, runner)
        return True
    except Exception:
        return False


def _ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def register_scheduled_task(command, runner=None, os_name=None):
    """(Re)register the AtLogOn task pointing at THIS build's
    companion command, replacing any old-path registration."""
    if (os_name or os.name) != "nt":
        return False
    command = list(command)
    arguments = " ".join('"%s"' % a for a in command[1:])
    working = os.path.dirname(os.path.abspath(command[0])) \
        if os.path.sep in command[0] else HERE
    if len(command) > 1 and command[1].endswith(
            "inspecto_companion.py"):
        working = os.path.dirname(os.path.abspath(command[1]))
    script = (
        "$action = New-ScheduledTaskAction -Execute %s "
        "-Argument %s -WorkingDirectory %s; "
        "$trigger = New-ScheduledTaskTrigger -AtLogOn "
        "-User $env:USERNAME; "
        "$settings = New-ScheduledTaskSettingsSet "
        "-RestartCount 999 -RestartInterval "
        "(New-TimeSpan -Minutes 1) -ExecutionTimeLimit 0 "
        "-MultipleInstances IgnoreNew; "
        "Register-ScheduledTask -TaskName '%s' -Action $action "
        "-Trigger $trigger -Settings $settings -Force | Out-Null"
        % (_ps_quote(command[0]), _ps_quote(arguments),
           _ps_quote(working), TASK_NAME))
    out = _run_powershell(script, runner)
    if getattr(out, "returncode", 0):
        raise RuntimeError(
            "scheduled task registration failed: %s"
            % ((out.stderr or out.stdout or "")[-400:]))
    return True


def replace_old_companions(runner=None, lister=None, killer=None,
                           os_name=None, expected_command=None,
                           config_path=CONFIG_PATH):
    """Disable the old task, terminate every companion process
    (any path/version), verify none survive. Returns the evidence
    dict; survivors non-empty means the caller must not start or
    claim the new companion."""
    expected = expected_command or companion_command(config_path)
    state = scheduled_task_state(runner=runner, os_name=os_name)
    elsewhere = task_points_elsewhere(state, expected)
    task_disabled = False
    if state.get("exists"):
        task_disabled = disable_scheduled_task(
            runner=runner, os_name=os_name)
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    from inspecto_companion import terminate_companion_processes
    result = terminate_companion_processes(
        lister=lister, killer=killer, os_name=os_name)
    if not result["verified"] and not result["survivors"]:
        # Process listing unavailable: at least stop the recorded
        # pid, and say verification was impossible - the heartbeat
        # version gate is then the final proof.
        recorded = stop_recorded_companion(config_path)
        if recorded and recorded not in result["killed"]:
            result["killed"].append(recorded)
    return {"task": state, "taskPointsElsewhere": elsewhere,
            "taskDisabled": task_disabled, **result}


# --------------------------------------------------------------------------
# Setup preflight cleanup (Danny 2026-12-15 screenshot): Setup used
# to open the new GUI while an old GUI/companion/scheduled task was
# still alive, so the machine could show build .3 in the header and
# still run a 3.8.5 companion. Setup-Inspecto-Wand.bat now runs
# `--cleanup-old` BEFORE launching the GUI: remove every Wand
# scheduled task, terminate every Wand GUI + companion process tree
# (any folder/version, which also stops their jobs/tool children),
# verify by re-listing, and only then launch this build. CONNECT
# re-registers the AtLogOn task for THIS build when autostart is on.
# --------------------------------------------------------------------------
KNOWN_TASK_NAMES = {
    "agentinspectocompanion", "inspectowand", "inspecto wand",
    "agent inspecto companion", "inspecto companion",
}


def _command_tokens(command):
    return [t.strip('"\'') for t in re.split(r"\s+", str(command or ""))
            if t.strip('"\'')]


def _token_basenames(command):
    return [os.path.basename(t.replace("\\", "/")).lower()
            for t in _command_tokens(command)]


def is_wand_gui_process(proc):
    """True only for a proven Wand GUI process (not an editor/grep
    mentioning the filename): python/pyw running inspecto_setup.pyw
    or inspecto_wand.py without --companion, or InspectoWand.exe
    without --companion."""
    if not isinstance(proc, dict):
        return False
    cmd = str(proc.get("commandLine") or "")
    tokens = [t.lower() for t in _command_tokens(cmd)]
    basenames = _token_basenames(cmd)
    name = os.path.basename(str(proc.get("name") or "")).lower()
    if not name and tokens:
        name = os.path.basename(tokens[0].replace("\\", "/"))
    if "--companion" in tokens or "--cleanup-old" in tokens:
        return False
    if name in ("inspectowand.exe", "inspectowand",
                "inspecto-wand.exe", "inspecto-wand"):
        return True
    python_names = {"python", "python.exe", "pythonw", "pythonw.exe",
                    "python3", "py", "py.exe", "pyw", "pyw.exe"}
    if name not in python_names and not re.match(
            r"python3?\.\d+(\.exe)?$", name):
        return False
    return ("inspecto_setup.pyw" in basenames
            or "inspecto_wand.py" in basenames)


def wand_process_role(proc):
    """'companion' | 'gui' | None for a system process row."""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        from inspecto_companion import is_companion_process
        if is_companion_process(proc):
            return "companion"
    except Exception:
        pass
    return "gui" if is_wand_gui_process(proc) else None


def find_wand_processes(processes, exclude_pids=()):
    excluded = {os.getpid()} | {int(p) for p in exclude_pids if p}
    found = []
    for proc in processes or []:
        if not isinstance(proc, dict) or proc.get("pid") in excluded:
            continue
        role = wand_process_role(proc)
        if role:
            found.append({**proc, "role": role,
                          "build": process_build_label(proc, role)})
    return found


def process_build_label(proc, role=None):
    """Best-effort version/build of the copy a process runs, read
    from its script path. 'unknown' when the file is gone - the
    process is still removed; only the label is unknown."""
    role = role or wand_process_role(proc)
    wanted = ("inspecto_companion.py" if role == "companion"
              else "inspecto_setup.pyw")
    for token in _command_tokens((proc or {}).get("commandLine")):
        if os.path.basename(token.replace("\\", "/")).lower() != wanted:
            continue
        try:
            with open(token, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return "unknown"
        if role == "companion":
            match = re.search(r'VERSION\s*=\s*"([^"]+)"', text)
            return match.group(1) if match else "unknown"
        version = re.search(r'GUI_VERSION\s*=\s*"([^"]+)"', text)
        stamp = re.search(r'GUI_BUILD_STAMP\s*=\s*"([^"]+)"', text)
        if version and stamp:
            return "%s build %s" % (version.group(1), stamp.group(1))
        return version.group(1) if version else "unstamped/old"
    return "unknown"


def is_wand_scheduled_task(task):
    """Known Wand task names always match; any other task matches
    only when its name says Inspecto AND its action launches a Wand
    GUI/companion file - unrelated tasks are never touched."""
    if not isinstance(task, dict):
        return False
    name = str(task.get("name") or "").strip().lower()
    if name in KNOWN_TASK_NAMES:
        return True
    action = " ".join(str(task.get(key) or "") for key in
                      ("execute", "arguments", "workingDirectory"))
    action = action.replace("\\", "/").lower()
    launches_wand = any(needle in action for needle in (
        "inspecto_companion.py", "inspecto_setup.pyw",
        "inspecto_wand.py", "inspectowand.exe"))
    return "inspecto" in name and launches_wand


def list_wand_scheduled_tasks(runner=None, os_name=None):
    """All scheduled tasks that is_wand_scheduled_task accepts.
    Returns None when the query itself failed (unverified), [] when
    the query ran and found none - cleanup must not confuse them."""
    if (os_name or os.name) != "nt":
        return []
    script = (
        "$rows = foreach ($t in Get-ScheduledTask "
        "-ErrorAction SilentlyContinue) { "
        "$a = @($t.Actions)[0]; "
        "[pscustomobject]@{name=[string]$t.TaskName; "
        "path=[string]$t.TaskPath; state=[string]$t.State; "
        "execute=[string]$a.Execute; "
        "arguments=[string]$a.Arguments; "
        "workingDirectory=[string]$a.WorkingDirectory} }; "
        "@($rows) | ConvertTo-Json -Compress")
    try:
        out = _run_powershell(script, runner)
        if getattr(out, "returncode", 0):
            return None
        data = json.loads((out.stdout or "").strip() or "[]")
    except Exception:
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None
    return [t for t in data if is_wand_scheduled_task(t)]


def remove_wand_scheduled_task(task, runner=None, os_name=None):
    """Stop + disable + unregister one Wand task (path-aware)."""
    if (os_name or os.name) != "nt":
        return False
    name = _ps_quote(task.get("name") or TASK_NAME)
    path = str(task.get("path") or "\\")
    path_arg = " -TaskPath %s" % _ps_quote(path) if path != "\\" else ""
    script = (
        "Stop-ScheduledTask -TaskName %s%s "
        "-ErrorAction SilentlyContinue; "
        "Disable-ScheduledTask -TaskName %s%s "
        "-ErrorAction SilentlyContinue | Out-Null; "
        "Unregister-ScheduledTask -TaskName %s%s "
        "-Confirm:$false -ErrorAction SilentlyContinue"
        % (name, path_arg, name, path_arg, name, path_arg))
    try:
        out = _run_powershell(script, runner)
        return not getattr(out, "returncode", 0)
    except Exception:
        return False


def cleanup_old_wand(lister=None, killer=None, runner=None,
                     os_name=None, config_path=CONFIG_PATH,
                     exclude_pids=(), sleep=None, rounds=3):
    """Setup preflight: remove Wand tasks + GUI/companion process
    trees, then verify none survive. verified=False (survivors or
    listing unavailable) means Setup must NOT launch into a mixed
    old/new state. Stale lock/show/restart files and the legacy
    INSPECTO-KILL latch are deleted only after verification."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    from inspecto_companion import (kill_process_pid,
                                    list_system_processes)
    lister = lister or (lambda: list_system_processes(
        os_name=os_name))
    killer = killer or (lambda pid: kill_process_pid(
        pid, os_name=os_name))
    sleep = sleep or time.sleep
    tasks_before = list_wand_scheduled_tasks(
        runner=runner, os_name=os_name)
    tasks_removed = []
    for task in tasks_before or []:
        if remove_wand_scheduled_task(task, runner=runner,
                                      os_name=os_name):
            tasks_removed.append(task.get("name"))
    tasks_after = list_wand_scheduled_tasks(
        runner=runner, os_name=os_name)
    listed = False
    found, killed, survivors = [], [], []
    for round_no in range(max(1, rounds)):
        procs = lister()
        if procs:
            listed = True
        survivors = find_wand_processes(procs, exclude_pids)
        for proc in survivors:
            if proc not in found:
                found.append(proc)
        if not survivors:
            break
        for proc in survivors:
            if killer(proc["pid"]) and proc["pid"] not in killed:
                killed.append(proc["pid"])
        if round_no + 1 < rounds:
            sleep(0.4)
    else:
        procs = lister()
        if procs:
            listed = True
        survivors = find_wand_processes(procs, exclude_pids)
    verified = bool(listed and not survivors
                    and tasks_after is not None and not tasks_after)
    files_removed = []
    if verified:
        stale = [gui_lock_path(config_path), gui_show_path(config_path),
                 gui_restart_path(config_path), lock_path(config_path)]
        try:
            from inspecto_companion import companion_lock_path
            stale.append(companion_lock_path(config_path))
        except Exception:
            pass
        for path in stale:
            try:
                os.remove(path)
                files_removed.append(os.path.basename(path))
            except OSError:
                pass
    return {"build": GUI_BUILD_STAMP, "version": GUI_VERSION,
            "tasksFound": tasks_before, "tasksRemoved": tasks_removed,
            "taskSurvivors": tasks_after,
            "processesFound": found, "killed": killed,
            "survivors": survivors, "verified": verified,
            "filesRemoved": files_removed}


def cleanup_old_wand_lines(result):
    """Human summary for the Setup console (no token, no paths)."""
    lines = ["Inspecto Wand %s build %s - removing old Wand "
             "copies before launch..." % (result.get("version"),
                                          result.get("build"))]
    tasks = result.get("tasksFound")
    lines.append("  scheduled tasks: %s found, %d removed"
                 % ("unknown" if tasks is None else len(tasks),
                    len(result.get("tasksRemoved") or [])))
    for proc in result.get("processesFound") or []:
        lines.append("  %s pid %s (%s) - %s"
                     % (proc.get("role"), proc.get("pid"),
                        proc.get("build") or "unknown",
                        "stopped" if proc.get("pid")
                        in (result.get("killed") or [])
                        else "STILL RUNNING"))
    if not result.get("processesFound"):
        lines.append("  processes: none running")
    if result.get("verified"):
        lines.append("  verified: no old Wand GUI, companion or "
                     "scheduled task remains. Launching this build.")
    else:
        lines.append("  NOT verified: an old Wand copy may still "
                     "be running. Setup will not launch into a "
                     "mixed state - close it and run Setup again.")
    return lines


def _run_checked(cmd, token="", **kwargs):
    """subprocess.run(check=True) that keeps the child's output.

    Under pythonw a bare CalledProcessError string is all the GUI
    could show - the PowerShell installer's real reason (task
    registration denied, python not found, companion exited at
    startup) was captured and thrown away. Surface the tail,
    scrubbed of the token, so CONNECT failures name their cause.
    """
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              check=True, **kwargs)
    except subprocess.CalledProcessError as exc:
        out = ((exc.stdout or "") + "\n" + (exc.stderr or "")).strip()
        if token:
            out = out.replace(token, "***")
        tail = out[-600:] if out else "(no output)"
        raise RuntimeError("%s failed (exit %s): %s"
                           % (os.path.basename(str(cmd[0])),
                              exc.returncode, tail)) from exc


def install(token, config, autostart):
    config = preserve_owner_config(config, load_saved_config())
    # CONNECT cleanup: a legacy INSPECTO-KILL file is deleted and
    # never honoured; there is no lock to clear or keep.
    clear_legacy_lock(CONFIG_PATH)
    os.makedirs(config["fences"][0], exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)
    # Replace, do not race: disable the old scheduled task and
    # terminate ALL old companion processes before starting this
    # build. Survivors = explicit failure, no new start, no
    # Connected claim (an old build winning the heartbeat is the
    # exact live bug this prevents).
    replaced = replace_old_companions()
    if replaced.get("survivors"):
        pids = ", ".join(str(p.get("pid"))
                         for p in replaced["survivors"])
        raise RuntimeError(
            "old companion process(es) still running (pid %s) "
            "after termination attempts - new companion NOT "
            "started. Close them (Task Manager: pythonw / "
            "InspectoWand running inspecto_companion.py) and "
            "press CONNECT again." % pids)
    if sys.platform.startswith("win"):
        _run_checked(["setx", "INSPECTO_TOKEN", token],
                     token=token, **_hidden_kwargs())
        os.environ["INSPECTO_TOKEN"] = token
        script = os.path.join(EXE_DIR, "install-windows.ps1")
        if os.path.exists(script):
            # Token travels via INSPECTO_TOKEN env, never argv
            # (visible in process lists). The script re-registers
            # the task at this build's path (or unregisters it
            # with -NoAutostart), starts the companion, and
            # verifies the startup receipt version.
            cmd = ["powershell", "-WindowStyle", "Hidden",
                   "-ExecutionPolicy", "Bypass", "-File", script,
                   "-ExpectedVersion", companion_disk_version()]
            if not autostart:
                cmd.append("-NoAutostart")
            _run_checked(cmd, token=token, **_hidden_kwargs())
        else:
            # Frozen exe without the script: replace the task
            # registration ourselves, then start directly.
            if autostart:
                register_scheduled_task(companion_command())
            else:
                unregister_scheduled_task()
            subprocess.Popen(companion_command(),
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             **_hidden_kwargs())
    else:
        os.environ["INSPECTO_TOKEN"] = token
        subprocess.Popen(companion_command(),
                         stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         start_new_session=True)
    return replaced


def parse_version(text):
    """Dotted-numeric version -> tuple of ints, or None.

    Anything else (missing, '?', prerelease suffixes, junk) is
    unparsable and must never drive an update decision."""
    if not isinstance(text, str):
        return None
    cleaned = text.strip().lstrip("vV")
    if not re.fullmatch(r"\d+(\.\d+)*", cleaned):
        return None
    return tuple(int(part) for part in cleaned.split("."))


def _version_key(parsed, width):
    return parsed + (0,) * (width - len(parsed))


def update_decision(local, remote):
    """(action, message) for local vs remote version strings.

    action is 'refuse' (downgrade/equal/unparsable: change nothing)
    or 'available' (remote strictly newer). Numeric compare, so
    3.10.0 > 3.8.5 even though string compare says the opposite."""
    local_parsed = parse_version(local)
    remote_parsed = parse_version(remote)
    if local_parsed is None or remote_parsed is None:
        return ("refuse",
                "Update check refused: could not parse version "
                "(local %r, update source %r). Nothing was changed."
                % (local, remote))
    width = max(len(local_parsed), len(remote_parsed))
    local_key = _version_key(local_parsed, width)
    remote_key = _version_key(remote_parsed, width)
    if remote_key < local_key:
        return ("refuse",
                "Already on a newer version (%s). Update source has "
                "%s; downgrade refused." % (local, remote))
    if remote_key == local_key:
        return ("refuse",
                "Already on the latest version (%s)." % local)
    return ("available",
            "Update available: %s (you run %s). Download the full "
            "Wand package from %s and unzip it over this folder, "
            "then hit Connect. One-file overwrite is disabled so "
            "GUI, installer and protocol stay in sync."
            % (remote, local, RELEASES_URL))


def check_update(source=None, local=None):
    """Check the update source version; never writes any file."""
    if source is None and getattr(sys, "frozen", False):
        return ("You run the packaged exe (version %s). New builds: %s"
                % (local_version(), RELEASES_URL))
    if source is None:
        req = urllib.request.Request(
            UPDATE_URL, headers={"User-Agent": "inspecto-setup"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            source = resp.read().decode()
    match = re.search(r'VERSION\s*=\s*"([^"]+)"', source)
    remote = match.group(1) if match else None
    _action, message = update_decision(
        local if local is not None else companion_disk_version(), remote)
    return message


def load_saved_config():
    try:
        with open(CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


# --------------------------------------------------------------------------
# Pure GUI state helpers (no tkinter; unit-tested in tests/test_gui_state.py)
# --------------------------------------------------------------------------
def tools_ready(tools):
    """(installed, total) from detect_tool dicts."""
    rows = list(tools or [])
    return (sum(1 for t in rows if t.get("installed")), len(rows))


# Tools-tab selection persistence + honest install progress.
# Selection lives next to the companion config
# (~/.inspecto-wand-tools.json beside ~/.inspecto-companion.json)
# so it survives restarts without touching the companion config.
DEFAULT_TOOL_SELECTION = ("nuclei", "httpx", "subfinder", "katana",
                          "ffuf", "dalfox")


def tools_state_path(config_path=CONFIG_PATH):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-tools.json")


def load_tool_selection(path, available, default=DEFAULT_TOOL_SELECTION):
    """Saved selection, in display order. A saved empty list is a
    real choice (owner deselected everything) and stays empty;
    only a missing/corrupt file falls back to the default set.
    Unknown names (tools removed in a newer build) are dropped."""
    available = list(available or [])
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        data = None
    saved = data.get("selected") if isinstance(data, dict) else data
    if not isinstance(saved, list):
        saved = list(default or ())
    chosen = {name for name in saved if isinstance(name, str)}
    return [name for name in available if name in chosen]


def save_tool_selection(path, selected, available=None):
    """Persist the selection atomically (tmp + replace). Returns
    True on success; a failed save never breaks the GUI."""
    names = [str(name) for name in (selected or [])]
    if available is not None:
        allowed = set(available)
        names = [name for name in names if name in allowed]
    seen = set()
    names = [n for n in names if not (n in seen or seen.add(n))]
    tmp = str(path) + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"selected": names}, fh, indent=2)
        os.replace(tmp, path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False
    return True


def apply_selection(names, selected):
    """Select-all / deselect-all state for every tool name."""
    return {name: bool(selected) for name in (names or [])}


def install_progress(total, completed, current_name=None):
    """Determinate install progress from FINISHED tools only.

    The installer reports no byte percentage, so percent counts
    completed tools and nothing else - the running tool shows as
    an indeterminate pulse in the GUI, never as invented percent.
    current is the 1-based position of the tool in flight, or
    None when nothing is running (empty queue / all finished)."""
    total = max(0, int(total or 0))
    completed = min(total, max(0, int(completed or 0)))
    percent = int(100 * completed / total) if total else 0
    current = completed + 1 if 0 <= completed < total else None
    if not total:
        label = "No tools queued"
    elif current is None:
        label = "Finished %d of %d tools" % (completed, total)
    elif current_name:
        label = "Installing tool %d of %d: %s" % (current, total,
                                                  current_name)
    else:
        label = "Installing tool %d of %d" % (current, total)
    return {"total": total, "completed": completed,
            "percent": percent,
            "fraction": (completed / total) if total else 0.0,
            "current": current, "currentName": current_name,
            "label": label}


def tool_chip_state(status):
    """Per-tool status chip (text, kind) for the install queue.
    kind drives the chip colours: queued / installing / done /
    failed. Installer result statuses fold into done/failed."""
    mapping = {
        "queued": ("queued", "queued"),
        "installing": ("installing...", "installing"),
        "done": ("done", "done"),
        "installed": ("done", "done"),
        "already-installed": ("done", "done"),
        "failed": ("failed", "failed"),
        "stopped": ("stopped", "failed"),
        "no-installer": ("failed", "failed"),
        "unknown-tool": ("failed", "failed"),
        "consent-required": ("failed", "failed"),
    }
    return mapping.get(str(status or ""), ("queued", "queued"))


def activity_buckets(records, now, count=12, span_seconds=3600):
    """Ok/fail counts per time bucket over the trailing span, oldest
    first. Records without a numeric ts are ignored."""
    width = span_seconds / float(count)
    buckets = [{"ok": 0, "fail": 0} for _ in range(count)]
    for rec in records or []:
        ts = rec.get("ts")
        if not isinstance(ts, (int, float)):
            continue
        age = now - ts
        if age < 0 or age >= span_seconds:
            continue
        idx = count - 1 - int(age // width)
        ok = rec.get("exitCode") in (0, None) and not rec.get("timedOut")
        buckets[idx]["ok" if ok else "fail"] += 1
    return buckets


def heartbeat_label(raw):
    """Friendly one-line heartbeat state; raw detail stays in the log."""
    text = str(raw or "")
    if text.startswith("online"):
        return ("Online", True)
    if "unreachable" in text:
        return ("Unreachable", False)
    if "not seen" in text or "not there" in text:
        return ("Not seen yet", False)
    if "no token" in text:
        return ("No token yet", False)
    return (text or "Unknown", False)


def setup_steps(token, relay, work_dir):
    """Which setup steps look complete: [token, relay+folder, ready]."""
    has_token = bool(str(token or "").strip())
    has_place = bool(str(relay or "").strip()) and bool(
        str(work_dir or "").strip())
    return [has_token, has_place, has_token and has_place]


# --------------------------------------------------------------------------
# Gen Prompt: one copy-ready prompt the owner pastes to ANY agent.
# Installation steps, relay URL, the CURRENT token, instance names,
# a commands overview and the full-access note. The same prompt text
# ships in the extension popup and the relay dashboard - keep the
# three copies identical. Freshness contract: values are re-read at
# click time (token field, else the live INSPECTO_TOKEN user
# environment / registry; relay + instance from the fields, else the
# saved config re-read from disk), never from a value cached at
# startup. With no relay/token configured the prompt carries
# clearly-marked placeholders plus setup instructions instead of
# inventing values. The token is never logged.
# --------------------------------------------------------------------------
def gen_prompt(relay_url="", token="", instance="", wand_instance="",
               generated_at=""):
    relay = str(relay_url or "").strip().rstrip("/")
    token = str(token or "").strip()
    instance = str(instance or "").strip() or "main"
    wand = str(wand_instance or "").strip() or "companion-main"
    when = str(generated_at or "").strip()
    relay_shown = relay or "<PASTE_RELAY_URL>"
    token_shown = token or "<PASTE_TOKEN>"
    lines = [
        "You now have full access to my browser and machine through Agent Inspecto + Inspecto Wand. Set yourself up end to end and start using it - do not ask me technical questions.",
        "",
        "FULL ACCESS - READ FIRST",
        "- The token below is full access: run JS in any open tab with my live signed-in sessions, read network traffic and cookies, intercept requests, and (via Wand) run commands and touch files on my machine inside its work folder. There is no per-site gate.",
        "- Treat the token as a password: never log it, commit it, or share it. There is no lock switch. An \"emergency stop\" error means I stopped that job once; it is not a lock, ask me before retrying.",
        "- Only touch tabs, sites and files the current task needs. Prefer read-only probes; restore anything you change.",
        "",
        "CONNECTION" + (" (generated " + when + " - if setup fails with 401, ask me to press Gen Prompt again; the token may have rotated)" if when else ""),
        "Relay URL: " + relay_shown,
        "Token: " + token_shown,
        "Browser instance: " + instance,
        "Wand instance: " + wand,
        "Auth: header \"X-Bridge-Token: <token>\" on every relay request.",
        "",
    ]
    if not relay or not token:
        missing = ("RELAY/TOKEN" if not relay and not token
                   else "RELAY" if not relay else "TOKEN")
        lines += [
            "SETUP NEEDED - NO " + missing + " CONFIGURED YET",
            "The <PASTE_...> placeholders above are not real values. Before anything else, help me create them:",
            "1. Token: open the Agent Inspecto popup and press Generate (or dashboard Tokens tab -> Add token). The same token must live in the extension, the relay and Wand.",
            "2. Relay: use my existing relay URL (check the popup Relay field), or self-host it: clone https://github.com/dankezo/agent-inspecto and run BRIDGE_TOKEN=<token> python3 relay/server.py - expose it over https if you are not on my machine.",
            "3. Then ask me to press Gen Prompt again so you get this prompt with the live values filled in. Do not invent a token or a relay URL.",
            "",
        ]
    lines += [
        "INSTALLATION",
        "1. Relay: if nothing answers at the relay URL, clone https://github.com/dankezo/agent-inspecto and run: BRIDGE_TOKEN=" + token_shown + " python3 relay/server.py (keep it running in the background). If it answers, skip this step.",
        "2. Extension: load Agent Inspecto in my Chrome/Edge (store build, or the unpacked extension/ folder from the repo with developer mode on), open its popup, paste the relay URL and token above, set Instance to " + instance + ", press Save, and confirm the popup says connected. If you cannot control my browser, give me exactly those clicks and nothing else.",
        "3. Wand (machine hands): install from https://github.com/dankezo/inspecto-wand (Setup-Inspecto-Wand.bat or InspectoWand.exe), paste the same relay URL and token, pick a work folder, press CONNECT. Skip if the dashboard already shows a companion instance awake.",
        "4. MCP (if your client supports it): register this server, then reload it:",
        "   {\"mcpServers\":{\"agent-inspecto\":{\"command\":\"npx\",\"args\":[\"-y\",\"-p\",\"agent-inspecto\",\"agent-inspecto-mcp\"],\"env\":{\"BRIDGE_URL\":\"" + relay_shown + "\",\"BRIDGE_TOKEN\":\"" + token_shown + "\"}}}}",
        "5. Verify: BRIDGE_URL=" + relay_shown + " BRIDGE_TOKEN=" + token_shown + " npx -y agent-inspecto tabs",
        "   (or POST " + relay_shown + "/cmd with {\"type\":\"tabs\"}). Report one line: connected, how many tabs you see, and which instances. Fix failures yourself first; come back only with the exact error and the one click you need.",
        "",
        "COMMANDS OVERVIEW",
        "- REST: POST " + relay_shown + "/cmd {\"type\":..., \"instance\":\"" + instance + "\", ...} returns {\"id\":...}; GET " + relay_shown + "/result/<id>?wait=25 waits for the result. GET " + relay_shown + "/sessions lists live instances.",
        "- Browser types: eval (async JS in the page, return a JSON value), tabs, tabs_create, snapshot, netlog_start/netlog_stop/netlog, consolelog, intercept, cookies/cookie_set/cookie_delete, storage, har, sysinfo. Target a tab by originPattern, tabId or urlSubstring.",
        "- Machine types (Wand - route with \"instance\":\"" + wand + "\"): companion_exec, companion_job, companion_file, companion_lab, companion_sysinfo, companion_proxy (action on/off/status - one-toggle SSH+sing-box gateway, exit lane exit-vm).",
        "- MCP tools mirror these: run_page_js, replay_via_fetch, netlog, consolelog, cookies, tabs, tabs_create, snapshot.",
        "- Full guide: AGENT_GUIDE.md in the agent-inspecto repo.",
    ]
    return "\n".join(lines)



def pdcp_key_status(environ=None, registry_reader=None, home=None):
    """(configured, message) for asnmap's free PDCP key. Checks
    process env, Windows user registry and pdcp.yaml; the value
    itself is never returned or displayed."""
    env = os.environ if environ is None else environ
    if str(env.get("PDCP_API_KEY") or "").strip():
        return True, "PDCP key configured - asnmap is ready."
    if registry_reader is None and os.name == "nt":
        def registry_reader():
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                "Environment") as key:
                return winreg.QueryValueEx(key, "PDCP_API_KEY")[0]
    if registry_reader is not None:
        try:
            if str(registry_reader() or "").strip():
                return True, "PDCP key configured - asnmap is ready."
        except Exception:
            pass
    home = home or env.get("USERPROFILE") or os.path.expanduser("~")
    candidates = [os.path.join(home, ".config", "projectdiscovery",
                               "pdcp.yaml")]
    if env.get("APPDATA"):
        candidates.append(os.path.join(
            env["APPDATA"], "projectdiscovery", "pdcp.yaml"))
    for path in candidates:
        try:
            with open(path, encoding="utf-8") as fh:
                if re.search(r"(?m)^\s*api-key\s*:\s*\S+", fh.read()):
                    return True, ("PDCP key configured - "
                                  "asnmap is ready.")
        except OSError:
            pass
    return False, ("asnmap needs a free PDCP API key. "
                   "Get one, paste it here, then Save & verify.")


def save_pdcp_api_key(key, environ=None, registry_writer=None,
                      home=None):
    """Persist the PDCP key without argv/log exposure. Windows:
    HKCU Environment via winreg. Other platforms: ProjectDiscovery
    pdcp.yaml with owner-only permissions. Returns storage label."""
    value = str(key or "").strip()
    if not value or any(ch.isspace() for ch in value):
        raise ValueError("Paste the PDCP API key first.")
    env = os.environ if environ is None else environ
    env["PDCP_API_KEY"] = value
    if registry_writer is not None or os.name == "nt":
        if registry_writer is None:
            def registry_writer(v):
                import winreg
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                                      "Environment") as reg:
                    winreg.SetValueEx(reg, "PDCP_API_KEY", 0,
                                      winreg.REG_SZ, v)
        registry_writer(value)
        return "user environment"
    home = home or env.get("USERPROFILE") or os.path.expanduser("~")
    folder = os.path.join(home, ".config", "projectdiscovery")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "pdcp.yaml")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("api-key: %s\n" % value).encode())
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return "pdcp.yaml"


def verify_pdcp_api_key(key, runner=None, binary=None):
    """Run asnmap once against google.com with the key only in the
    child environment. Returns (ok, message); key never appears
    in argv, message or logs."""
    value = str(key or "").strip()
    if not value:
        return False, "Paste the PDCP API key first."
    if binary is None:
        try:
            from inspecto_companion import resolve_tool_candidates
            candidates = resolve_tool_candidates("asnmap")
            binary = candidates[0] if candidates else "asnmap"
        except Exception:
            binary = "asnmap"
    argv = [binary, "-auth=false", "-json", "-silent", "-duc",
            "-d", "google.com"]
    env = dict(os.environ)
    env["PDCP_API_KEY"] = value
    if runner is None:
        def runner(argv2, env2):
            return subprocess.run(
                argv2, env=env2, input="", capture_output=True,
                text=True, timeout=90, **_hidden_kwargs())
    try:
        proc = runner(argv, env)
    except Exception as exc:
        return False, "asnmap verify could not run: %s" % exc
    stdout = getattr(proc, "stdout", "") or ""
    stderr = getattr(proc, "stderr", "") or ""
    if getattr(proc, "returncode", None) == 0 and \
            '"as_number"' in stdout:
        return True, "Verified - asnmap returned real ASN data."
    detail = (stderr or stdout).strip().splitlines()
    detail = detail[-1][:160] if detail else "no output"
    if value in detail:
        detail = detail.replace(value, "***")
    return False, "asnmap verify failed: %s" % detail


def live_env_token(environ=None, registry_reader=None):
    """Current INSPECTO_TOKEN, read live at call time. On Windows
    the user environment lives in HKCU\\Environment and setx does
    not update already-running processes, so the registry is the
    freshest source; the process environment is the fallback."""
    if registry_reader is None and os.name == "nt":
        def registry_reader():
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                "Environment") as key:
                return winreg.QueryValueEx(key, "INSPECTO_TOKEN")[0]
    if registry_reader is not None:
        try:
            value = str(registry_reader() or "").strip()
            if value:
                return value
        except Exception:
            pass
    env = os.environ if environ is None else environ
    return str(env.get("INSPECTO_TOKEN", "") or "").strip()


def resolve_connect_token(field_token, saved_token):
    """CONNECT token: a pasted field wins; blank reuses the saved
    INSPECTO_TOKEN. Pure helper so the blank-field path is tested
    without a GUI. The value is never logged or displayed."""
    return (str(field_token or "").strip()
            or str(saved_token or "").strip())


def saved_token_indicator(has_saved_token):
    """Masked saved-token hint. Fixed bullets only: no value, no
    length, nothing that narrows the token down."""
    if has_saved_token:
        return "Saved token found (********) - leave blank to reuse it, paste to replace it."
    return "No saved token yet - paste one to connect."


def resolve_gen_inputs(field_token, env_token, field_relay,
                       field_instance, saved_config, dirty):
    """Pure resolver for the freshness contract (unit-tested).
    A pasted token field is the owner's current intent and wins;
    otherwise the live environment token. Relay/instance fields
    edited since startup (dirty) win; untouched fields take the
    saved config re-read from disk at click time, so a relay
    changed elsewhere is the one the prompt carries."""
    saved = saved_config if isinstance(saved_config, dict) else {}
    dirty = dirty or {}
    token = str(field_token or "").strip() or str(env_token or "").strip()
    relay = (str(field_relay or "").strip() if dirty.get("relay")
             else str(saved.get("relay") or field_relay or "").strip())
    wand = (str(field_instance or "").strip() if dirty.get("instance")
            else str(saved.get("instance") or field_instance
                     or "").strip())
    return {
        "relay_url": relay.rstrip("/"),
        "token": token,
        "instance": "main",
        "wand_instance": wand or "companion-main",
    }

def format_age(seconds):
    """Compact age for the monitor: 12s, 3m, 2h, 1d."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 86400:
        return "%dh" % (seconds // 3600)
    return "%dd" % (seconds // 86400)


def monitor_summary(records, now):
    """What is running / ran recently, from audit records: jobs in the
    last hour (ok/fail), findings, last job, last recon budget."""
    records = list(records or [])
    hour = [r for r in records if isinstance(r.get("ts"), (int, float))
            and 0 <= now - r["ts"] < 3600]
    ok = sum(1 for r in hour if r.get("exitCode") in (0, None)
             and not r.get("timedOut"))
    findings = sum(r["findingCount"] for r in records
                   if r.get("kind") != "recon"
                   and isinstance(r.get("findingCount"), (int, float)))
    stamped = [r for r in records
               if isinstance(r.get("ts"), (int, float))]
    last = max(stamped, key=lambda r: r["ts"]) if stamped else None
    recon = [r for r in stamped if r.get("kind") == "recon"]
    last_recon = max(recon, key=lambda r: r["ts"]) if recon else None
    return {
        "jobsHour": len(hour), "okHour": ok,
        "failHour": len(hour) - ok,
        "findings": int(findings),
        "lastLabel": (str(last.get("tool") or last.get("profile")
                          or last.get("kind") or last.get("action")
                          or "job") if last else None),
        "lastAgeSec": (now - last["ts"]) if last else None,
        "lastOk": (last.get("exitCode") in (0, None)
                   and not last.get("timedOut")) if last else None,
        "reconRuns": len(recon),
        "lastRecon": ({"preset": last_recon.get("preset"),
                       "spent": last_recon.get("spent"),
                       "eventBudget": last_recon.get("eventBudget")}
                      if last_recon else None),
    }


def cron_summary(entries, now):
    """Scheduled-job state for the monitor: enabled count, next due,
    last result. Entries mirror companion inspecto-cron.json."""
    entries = [e for e in (entries or []) if isinstance(e, dict)]
    enabled = [e for e in entries if e.get("enabled", True)]
    next_due = None
    for entry in enabled:
        interval = max(60, int(entry.get("intervalSec") or 3600))
        due_in = (entry.get("lastRunAt") or 0) + interval - now
        if next_due is None or due_in < next_due:
            next_due = due_in
    ran = [e for e in entries
           if isinstance(e.get("lastResult"), dict)
           and isinstance(e["lastResult"].get("at"), (int, float))]
    last = max(ran, key=lambda e: e["lastResult"]["at"]) if ran else None
    return {"total": len(entries), "enabled": len(enabled),
            "nextDueInSec": next_due,
            "lastName": last.get("name") if last else None,
            "lastOk": (last["lastResult"].get("ok") if last else None)}


def tool_state_label(tool):
    """Tools-tab chip text: verified version beats bare presence."""
    if tool.get("verified") or (tool.get("installed")
                                and tool.get("version")):
        return "installed - %s" % (tool.get("version") or "verified")
    if tool.get("installed"):
        return "installed"
    if tool.get("found"):
        return "found, probe failed"
    if not tool.get("installers"):
        return "missing (detect-only)"
    return "missing (via %s)" % "/".join(tool["installers"])



def window_size(screen_width, screen_height):
    """Initial window size that always fits the screen (taskbar room).

    The 15-tool list used to push the window past Danny's screen with
    no way to reach Install. Cap height to the screen and let the
    Tools list scroll inside instead of growing the window.
    """
    try:
        sw, sh = int(screen_width), int(screen_height)
    except (TypeError, ValueError):
        sw, sh = 1280, 800
    width = min(640, max(520, sw - 48)) if sw > 568 else max(360, sw - 16)
    height = min(860, max(560, sh - 72)) if sh > 632 else max(420, sh - 48)
    return (width, height)

# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def main(argv=None):
    import tkinter as tk
    from tkinter import filedialog

    argv = list(sys.argv[1:] if argv is None else argv)
    if "--cleanup-old" in argv:
        # Setup bat preflight: prove no old Wand task/GUI/companion
        # survives before this build's window opens.
        result = cleanup_old_wand()
        for line in cleanup_old_wand_lines(result):
            print(line)
        return 0 if result["verified"] else 2
    start_tab = ("tools" if "--tools" in argv else
                 "monitor" if "--monitor" in argv else "setup")
    handoff_wait = "--handoff-wait" in argv
    # One window only - but only the SAME build may reuse it. The
    # lock payload carries version + build stamp + source hash, so
    # a launch of a newer build replaces an older/unstamped GUI
    # instead of politely showing the masquerading old window.
    _gui_lock = None
    acquire = None
    read_payload = None
    try:
        from inspecto_companion import (acquire_single_instance,
                                        read_lock_payload)
        acquire, read_payload = acquire_single_instance, read_lock_payload
    except Exception:
        acquire = None

    def try_acquire():
        if acquire is None:
            return None
        try:
            return acquire(gui_lock_path(),
                           dict(RUNNING_GUI_IDENTITY))
        except Exception:
            return None

    _gui_lock = try_acquire()
    if _gui_lock is None and handoff_wait:
        # Self-restart handoff: the old GUI is exiting; wait for
        # its lock instead of treating it as a rival window.
        deadline = time.time() + 15
        while _gui_lock is None and time.time() < deadline:
            time.sleep(0.25)
            _gui_lock = try_acquire()
    if _gui_lock is None:
        owner = read_payload(gui_lock_path()) if read_payload else None
        decision = gui_lock_decision(owner)
        if decision["action"] == "show":
            request_gui_show()
            if decision["reason"] == "owner-newer":
                try:
                    from tkinter import messagebox
                    messagebox.showinfo("Inspecto Wand",
                                        decision["message"])
                except Exception:
                    pass
            return 0
        # Replace: ask politely first (new-code GUIs yield in
        # pump), then verify + terminate a pre-stamp GUI that
        # ignores the request. Never kill an unproven pid.
        request_gui_restart(owner)
        deadline = time.time() + 4
        while _gui_lock is None and time.time() < deadline:
            time.sleep(0.25)
            _gui_lock = try_acquire()
        if _gui_lock is None and terminate_stale_gui(owner):
            deadline = time.time() + 6
            while _gui_lock is None and time.time() < deadline:
                time.sleep(0.25)
                _gui_lock = try_acquire()
        if _gui_lock is None:
            try:
                from tkinter import messagebox
                messagebox.showwarning(
                    "Inspecto Wand - restart needed",
                    decision["message"] + " It did not yield and "
                    "could not be verified as a Wand GUI process, "
                    "so nothing was killed. Close the old Wand "
                    "window (GUI pid %s) and launch Wand again; "
                    "this launch is build %s."
                    % ((owner or {}).get("pid"), GUI_BUILD_STAMP))
            except Exception:
                pass
            return 2
        clear_gui_restart()
    started_at = time.time()
    events = queue.Queue()

    root = tk.Tk()
    root.title("Inspecto Wand %s build %s"
               % (GUI_VERSION, GUI_BUILD_STAMP))
    for _icon in ("assets/wand-gem.ico", "wand-gem.ico"):
        _path = os.path.join(HERE, _icon)
        if os.path.exists(_path):
            try:
                root.iconbitmap(_path)
            except Exception:
                pass
            break
    else:
        for _icon in ("assets/wand-gem-64.png", "wand-gem-64.png"):
            _path = os.path.join(HERE, _icon)
            if os.path.exists(_path):
                try:
                    root._gem_icon = tk.PhotoImage(file=_path)
                    root.iconphoto(True, root._gem_icon)
                except Exception:
                    pass
                break
    root.configure(bg=BG)
    _sw, _sh = root.winfo_screenwidth(), root.winfo_screenheight()
    _w, _h = window_size(_sw, _sh)
    root.geometry("%dx%d+%d+%d" % (_w, _h, max(0, (_sw - _w) // 2),
                                   max(0, (_sh - _h) // 3)))
    root.minsize(min(520, _w), min(560, _h))
    root.maxsize(_sw, _sh)

    # ---- header: animated galaxy gem -------------------------------------
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=22, pady=(10, 0))
    gem = tk.Canvas(header, width=76, height=64, bg=BG,
                    highlightthickness=0)
    gem.pack(side="left")
    title_box = tk.Frame(header, bg=BG)
    title_box.pack(side="left", padx=(10, 0))
    tk.Label(title_box, text="Inspecto Wand", bg=BG, fg=TEXT,
             font=("Segoe UI", 17, "bold")).pack(anchor="w")
    subtitle = tk.Label(
        title_box, bg=BG, fg=MUTED, font=("Segoe UI", 10),
        text=header_build_text())
    subtitle.pack(anchor="w")
    dot = tk.Canvas(header, width=16, height=16, bg=BG,
                    highlightthickness=0)
    awake_text = tk.Label(header, text="Asleep", bg=BG, fg=MUTED,
                          font=("Segoe UI", 10, "bold"))
    awake_text.pack(side="right", pady=(10, 0))
    dot.pack(side="right", pady=(8, 0), padx=(0, 6))
    conn_text = tk.Label(title_box, text="Not connected", bg=BG,
                         fg=AMBER, font=("Segoe UI", 10, "bold"))
    conn_text.pack(anchor="w")

    motion = {"awake": False, "angle": 0.0, "job": None, "visible": True,
              "reduced": os.environ.get("INSPECTO_REDUCED_MOTION") == "1",
              "pulse": 0}

    def draw_gem():
        from wand_install import gem_facets, gem_spiral_points
        gem.delete("all")
        facets = gem_facets(38, 32, 56, 50)
        fills = {"outline": "#0e2e1a", "table": "#14532d",
                 "left": "#166534", "right": "#15803d",
                 "pavilion_l": "#0f3d22", "pavilion_r": "#14532d"}
        for name in ("outline", "pavilion_l", "pavilion_r",
                     "left", "right", "table"):
            gem.create_polygon(facets[name], fill=fills[name],
                               outline=GREEN, width=1)
        # The gem carries its galaxy always - it IS Wand. Awake makes
        # it bright and animated; asleep is the same galaxy, dim and
        # still (reduced motion also lands on this still frame).
        awake = motion["awake"]
        for x, y, r, bright in gem_spiral_points(
                motion["angle"], 38, 32, 17):
            fill = ("#ffffff" if bright else MINT) if awake \
                else ("#7fd6a4" if bright else "#2e7d4f")
            gem.create_oval(x - r, y - r, x + r, y + r,
                            fill=fill, outline="")
        for sx, sy in ((28, 20), (48, 18), (44, 42), (30, 44)):
            gem.create_oval(sx - 1, sy - 1, sx + 1, sy + 1,
                            fill="#ffffff" if awake else "#7fd6a4",
                            outline="")
        gem.create_polygon(facets["outline"], fill="",
                           outline=GREEN, width=2)
        dot.delete("all")
        color = GREEN if motion["awake"] else MUTED
        grow = 1.5 if (motion["awake"] and motion["pulse"] % 2
                       and not motion["reduced"]) else 0
        dot.create_oval(3 - grow, 3 - grow, 13 + grow, 13 + grow,
                        fill=color, outline="")

    def gem_tick():
        motion["job"] = None
        if not motion["visible"] or motion["reduced"]:
            draw_gem()
            return
        if motion["awake"]:
            motion["angle"] += 0.05
            motion["pulse"] += 1
        draw_gem()
        motion["job"] = root.after(50, gem_tick)

    def set_awake(awake):
        motion["awake"] = bool(awake)
        awake_text.configure(text="Awake" if awake else "Asleep",
                             fg=GREEN if awake else MUTED)
        draw_gem()
        if motion["job"] is None and not motion["reduced"]:
            gem_tick()

    def set_connection(state):
        """Header truth: green only on relay-verified heartbeat."""
        connected = bool(state and state.get("connected"))
        set_awake(connected)
        if connected:
            conn_text.configure(
                text="Connected - %s, heartbeat %ss ago"
                     % (state["instance"], int(state["ageSeconds"] or 0)),
                fg=GREEN)
        else:
            conn_text.configure(
                text="Not connected - %s" % (
                    (state or {}).get("reason") or "unknown"),
                fg=AMBER)

    root.bind("<Unmap>", lambda _e: motion.update(visible=False))
    root.bind("<Map>", lambda _e: (motion.update(visible=True),
                                   gem_tick() if motion["job"] is None
                                   else None))

    # ---- tab bar ----------------------------------------------------------
    tab_bar = tk.Frame(root, bg=BG)
    tab_bar.pack(fill="x", padx=22, pady=(8, 0))
    pages = {}
    tab_buttons = {}

    def show_tab(name):
        for key, page in pages.items():
            page.pack_forget()
            tab_buttons[key].configure(
                bg=CARD_HI if key == name else CARD,
                fg=GREEN if key == name else MUTED)
        pages[name].pack(fill="both", expand=True, padx=22, pady=(8, 10))
        if name == "monitor":
            refresh_monitor()
        if name == "tools":
            refresh_tools()

    for name, text in (("setup", "Setup"), ("monitor", "Monitor"),
                       ("tools", "Tools")):
        btn = tk.Button(tab_bar, text=text, relief="flat", bg=CARD,
                        fg=MUTED, font=("Segoe UI", 11, "bold"),
                        padx=18, pady=7,
                        command=lambda n=name: show_tab(n))
        btn.pack(side="left", padx=(0, 8))
        tab_buttons[name] = btn
        pages[name] = tk.Frame(root, bg=BG)

    def label(parent, text, bold=False, color=TEXT, size=10):
        lbl = tk.Label(parent, text=text, bg=BG, fg=color,
                       font=("Segoe UI", size, "bold" if bold else "normal"),
                       wraplength=470, justify="left")
        lbl.pack(anchor="w", pady=(6, 2))
        return lbl

    def entry(parent, value="", show=None):
        var = tk.StringVar(value=value)
        tk.Entry(parent, textvariable=var, show=show or "", bg=CARD,
                 fg=TEXT, insertbackground=GREEN, relief="flat",
                 font=("Segoe UI", 11)).pack(fill="x", ipady=4)
        return var

    def check(parent, text, value=True):
        var = tk.BooleanVar(value=value)
        tk.Checkbutton(parent, text=text, variable=var, bg=BG, fg=TEXT,
                       selectcolor=CARD, activebackground=BG,
                       activeforeground=TEXT,
                       font=("Segoe UI", 10)).pack(anchor="w")
        return var

    def hover(btn, base, hi):
        btn.bind("<Enter>", lambda _e: btn.configure(bg=hi))
        btn.bind("<Leave>", lambda _e: btn.configure(bg=base))
        return btn

    def card(parent, title):
        frame = tk.Frame(parent, bg=CARD, padx=12, pady=9)
        tk.Label(frame, text=title.upper(), bg=CARD, fg=MUTED,
                 font=("Segoe UI", 8, "bold")).pack(anchor="w")
        value = tk.Label(frame, text="-", bg=CARD, fg=TEXT,
                         font=("Segoe UI", 13, "bold"), wraplength=150,
                         justify="left")
        value.pack(anchor="w")
        return frame, value

    # ---- Setup tab ---------------------------------------------------------
    setup = pages["setup"]
    steps_row = tk.Frame(setup, bg=BG)
    steps_row.pack(fill="x", pady=(2, 4))
    step_pills = []
    for _text in ("1  Token", "2  Relay + folder", "3  Connect"):
        pill = tk.Label(steps_row, text=_text, bg=CARD, fg=MUTED,
                        font=("Segoe UI", 10, "bold"), padx=10, pady=6)
        pill.pack(side="left", expand=True, fill="x", padx=(0, 6))
        step_pills.append(pill)
    label(setup, "Wand token (from the Inspecto dashboard)", bold=True)
    token_var = entry(setup, show="*")
    saved_token_label = tk.Label(
        setup, text=saved_token_indicator(bool(live_env_token())),
        bg=BG, fg=MUTED, font=("Segoe UI", 9), wraplength=470,
        justify="left")
    saved_token_label.pack(anchor="w", pady=(3, 0))
    show_var = check(setup, "Show token", value=False)

    def toggle_show():
        for widget in setup.winfo_children():
            if isinstance(widget, tk.Entry) and widget.cget("show"):
                widget.configure(show="" if show_var.get() else "*")
    show_var.trace_add("write", lambda *_: toggle_show())

    label(setup, "This machine's name on the dashboard", bold=True)
    instance_var = entry(setup, "companion-main")
    label(setup, "Work folder (the agent can only touch files in here)",
          bold=True)
    work_var = entry(setup, "C:\\inspecto-work")

    def pick_dir():
        chosen = filedialog.askdirectory()
        if chosen:
            work_var.set(chosen)
    tk.Button(setup, text="Choose folder...", command=pick_dir, bg=CARD,
              fg=TEXT, relief="flat", font=("Segoe UI", 10)).pack(
                  anchor="w", pady=(6, 0))
    label(setup, "Relay (your self-hosted relay URL)", bold=True)
    relay_var = entry(setup, DEFAULT_RELAY)
    # Gen Prompt dirty snapshot: field values as loaded/restored.
    # A field differing from its snapshot at click time was edited
    # by the owner and wins over the saved config re-read.
    gen_snapshot = {"relay": relay_var.get(),
                    "instance": instance_var.get()}
    # One row, short labels: Setup must keep CONNECT (and the
    # Emergency stop / Lock row under it) on screen.
    update_row = tk.Frame(setup, bg=BG)
    update_row.pack(anchor="w")
    autostart_var = check(update_row, "Start with Windows")
    update_check_var = check(update_row, "Daily tool update check")
    auto_update_var = check(update_row, "Auto-update tools")
    for _child in update_row.winfo_children():
        _child.pack_configure(side="left", padx=(0, 14))

    def persist_update_flags(*_args):
        if save_update_flags(CONFIG_PATH, update_check_var.get(),
                             auto_update_var.get()):
            say("Update settings saved: daily check %s, auto-update "
                "%s. Wand picks this up on its next start."
                % ("on" if update_check_var.get() else "off",
                   "on" if auto_update_var.get() else "off"), ok=True)
    update_check_var.trace_add("write", persist_update_flags)
    auto_update_var.trace_add("write", persist_update_flags)
    label(setup, "Command access:", color=MUTED)
    profile_row = tk.Frame(setup, bg=BG)
    profile_row.pack(anchor="w")
    profile_vars = {
        "dev": check(profile_row, "Dev (git / python / node)"),
        "lab": check(profile_row, "Lab (docker / wsl)"),
    }
    for _child in profile_row.winfo_children():
        _child.pack_configure(side="left", padx=(0, 14))
    profile_vars["setup"] = check(
        setup, "Setup (winget / choco / go / pip - lets Wand "
               "install its own tools)")
    status_card = tk.Frame(setup, bg=CARD)
    status_card.pack(fill="x", pady=(8, 0))
    status_accent = tk.Frame(status_card, bg=MUTED, width=4)
    status_accent.pack(side="left", fill="y")
    status = tk.Label(status_card, text="Not connected yet.", bg=CARD,
                      fg=MUTED, font=("Segoe UI", 10), wraplength=460,
                      justify="left", padx=12, pady=9)
    status.pack(side="left", fill="x", expand=True)

    def say(text, ok=None):
        color = GREEN if ok else (RED if ok is False else MUTED)
        status.configure(text=text, fg=color)
        status_accent.configure(bg=color)

    def refresh_steps(*_args):
        states = setup_steps(
            token_var.get() or ("saved" if live_env_token() else ""),
            relay_var.get(), work_var.get())
        for pill, done in zip(step_pills, states):
            pill.configure(bg="#0a2e1a" if done else CARD,
                           fg=GREEN if done else MUTED)
    for _var in (token_var, relay_var, work_var):
        _var.trace_add("write", refresh_steps)
    refresh_steps()

    def connect():
        # Blank field reuses the saved INSPECTO_TOKEN (registry/env,
        # read live at click time). install() restarts the companion
        # so the reused token actually takes effect.
        token = resolve_connect_token(token_var.get(), live_env_token())
        if not token:
            say("Paste your token first - no saved token found.",
                ok=False)
            return
        relay = relay_var.get().strip()
        if not relay.startswith(("http://", "https://")):
            say("Paste your relay URL first (same one as in the "
                "Inspecto extension popup). Without it the companion "
                "cannot check in.", ok=False)
            return
        names = [n for n, v in profile_vars.items() if v.get()]
        config = build_config(instance_var.get(), relay,
                              work_var.get(), names,
                              tool_update_check=update_check_var.get(),
                              tool_auto_update=auto_update_var.get())
        was_legacy_locked = os.path.exists(lock_path(CONFIG_PATH))
        saved_token_label.configure(
            text=saved_token_indicator(True))
        say("Starting companion in the background, waiting for the "
            "relay heartbeat...")
        set_connection(None)
        root.update_idletasks()

        def work():
            try:
                install(token, config, autostart_var.get())
            except Exception as exc:
                events.put(("say", "Install failed: %s" % exc, False))
                return
            # Connected is proven, not assumed: poll /sessions until
            # this instance heartbeats fresh, wandAwake is true AND
            # the heartbeating version matches this GUI. An old
            # companion still answering is a version-mismatch, said
            # out loud - never Connected.
            deadline = time.time() + 40
            state = None
            last_error = None
            while time.time() < deadline:
                try:
                    data = relay_sessions(relay, token,
                                          config["instance"])
                    state = connection_state(data, config["instance"])
                    if state["connected"]:
                        break
                except Exception as exc:
                    last_error = exc
                time.sleep(2)
            events.put(("connection", state))
            if state and state["connected"]:
                cleared = (" Legacy INSPECTO-KILL file deleted."
                           if was_legacy_locked else "")
                events.put(("say", "Connected. Companion version %s "
                            "matches this Wand; Inspecto sees %s "
                            "awake (heartbeat %ss ago).%s"
                            % (state.get("version"),
                               config["instance"],
                               int(state["ageSeconds"] or 0),
                               cleared), True))
            else:
                status_file = None
                try:
                    from inspecto_companion import (
                        companion_status_path, read_status_file)
                    status_file = read_status_file(
                        companion_status_path(CONFIG_PATH))
                except Exception:
                    pass
                if last_error is not None and state is None:
                    events.put(("say", "Not connected: relay "
                                "unreachable or token rejected (%s). "
                                "Check relay URL + token match the "
                                "extension popup." % last_error, False))
                else:
                    events.put(("say", connection_diagnostic(
                        state or {}, relay, status_file), False))
        threading.Thread(target=work, daemon=True).start()

    def check_status():
        token = token_var.get().strip() or live_env_token() or ""
        if not token:
            say("A token is needed to check status.", ok=False)
            return
        relay = relay_var.get().strip()
        instance = instance_var.get().strip() or "companion-main"

        def work():
            try:
                data = relay_sessions(relay, token, instance)
            except Exception as exc:
                events.put(("connection", None))
                events.put(("say", "Not connected: relay unreachable "
                            "or token rejected (%s)." % exc, False))
                return
            state = connection_state(data, instance)
            events.put(("connection", state))
            events.put(("say", connection_diagnostic(state, relay),
                        state["connected"]))
        threading.Thread(target=work, daemon=True).start()

    def update():
        say("Checking for updates...")

        def work():
            try:
                events.put(("say", check_update(), True))
            except Exception as exc:
                events.put(("say", "Update failed: %s" % exc, False))
        threading.Thread(target=work, daemon=True).start()

    # -- Emergency stop (one-shot; there is no lock toggle) ----------
    emergency_buttons = []
    stopping = {"active": False}

    def run_in_stop_scope(fn):
        """Run a GUI job batch (install/update) inside an
        emergency-stop generation scope, so one stop cancels the
        rest of the batch instead of starting the next tool."""
        try:
            from inspecto_companion import shared_process_registry
        except Exception:
            fn()
            return
        with shared_process_registry().scope():
            fn()

    def emergency_stop_click():
        """One click, one event: stop GUI-owned installer processes
        here, ask the companion to stop its running/queued work,
        show Stopping... then Stopped N / ready. No latch is
        created or cleared - there is nothing to turn back off."""
        if stopping["active"]:
            return
        stopping["active"] = True
        for btn in emergency_buttons:
            btn.configure(state="disabled", text="Stopping...")
        say("Stopping current jobs...")

        def work():
            local_stopped = 0
            try:
                from inspecto_companion import \
                    shared_process_registry
                local_stopped = shared_process_registry() \
                    .stop_all()["stopped"]
            except Exception:
                pass
            ack = None
            try:
                nonce = request_emergency_stop(CONFIG_PATH)
                deadline = time.time() + 6
                while time.time() < deadline:
                    ack = read_stop_ack(CONFIG_PATH, nonce)
                    if ack is not None:
                        break
                    time.sleep(0.1)
            except Exception:
                ack = None
            text, ok = emergency_stop_message(ack, local_stopped)
            events.put(("emergency-stop-done", text, ok))
        threading.Thread(target=work, daemon=True).start()


    def gen_prompt_click():
        # Live re-read at click time: token field, else the current
        # INSPECTO_TOKEN (registry/env); relay + instance from the
        # fields when edited, else the saved config re-read from
        # disk. The prompt goes to the clipboard only - the token
        # is never written to the status line or any log.
        import datetime
        resolved = resolve_gen_inputs(
            token_var.get(), live_env_token(),
            relay_var.get(), instance_var.get(),
            load_saved_config(),
            {"relay": relay_var.get() != gen_snapshot["relay"],
             "instance": instance_var.get() != gen_snapshot["instance"]})
        prompt = gen_prompt(
            generated_at=datetime.datetime.now(
                datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            **resolved)
        root.clipboard_clear()
        root.clipboard_append(prompt)
        root.update()  # own the clipboard selection before returning
        if resolved["relay_url"] and resolved["token"]:
            say("Agent prompt copied - paste it to any agent.", ok=True)
        else:
            say("Prompt copied with setup placeholders - no %s "
                "configured yet."
                % ("token" if not resolved["token"] else "relay"),
                ok=False)

    # One balanced action row, full width: CONNECT is the primary
    # action, Emergency stop is integrated at the right end at the
    # same height - never an orphan button on its own row.
    buttons = tk.Frame(setup, bg=BG)
    buttons.pack(fill="x", pady=(10, 0))
    for col, weight in enumerate((18, 12, 9, 9, 14)):
        buttons.columnconfigure(col, weight=weight)
    hover(tk.Button(buttons, text="CONNECT", command=connect, bg=GREEN,
              fg="#06280f", activebackground="#4ade80", relief="flat",
              font=("Segoe UI", 12, "bold"), padx=12, pady=10),
          GREEN, "#4ade80").grid(row=0, column=0, sticky="nsew")
    for col, (text, cmd) in enumerate(
            (("Gen Prompt", gen_prompt_click),
             ("Status", check_status), ("Update", update)), start=1):
        tk.Button(buttons, text=text, command=cmd, bg=CARD, fg=TEXT,
                  activebackground=CARD_HI, activeforeground=TEXT,
                  relief="flat", font=("Segoe UI", 10), padx=8,
                  pady=10).grid(row=0, column=col, sticky="nsew",
                                padx=(8, 0))
    emergency_btn = tk.Button(
        buttons, text="Emergency stop",
        command=emergency_stop_click, bg="#3a1a14", fg="#ffb4a2",
        activebackground="#57251b", activeforeground="#ffb4a2",
        relief="flat", font=("Segoe UI", 9, "bold"), padx=4, pady=10)
    emergency_btn.grid(row=0, column=4, sticky="nsew", padx=(8, 0))
    emergency_buttons.append(emergency_btn)
    tk.Label(setup,
             text="Emergency stop stops current jobs once. Nothing "
                  "stays locked - the next command runs normally.",
             bg=BG, fg=MUTED, font=("Segoe UI", 9),
             anchor="e").pack(fill="x", pady=(6, 0))

    # ---- Monitor tab -------------------------------------------------------
    monitor = pages["monitor"]
    mon_status = label(monitor, "Heartbeat: unknown", bold=True)
    mon_meta = label(monitor, "", color=MUTED)
    cards_row = tk.Frame(monitor, bg=BG)
    cards_row.pack(fill="x", pady=(8, 0))
    mon_cards = {}
    for _key, _title in (("heartbeat", "Heartbeat"), ("queue", "Queue"),
                         ("tools", "Tools ready"), ("uptime", "Uptime")):
        _frame, _value = card(cards_row, _title)
        _frame.pack(side="left", expand=True, fill="both", padx=(0, 6))
        mon_cards[_key] = _value
    cards_row2 = tk.Frame(monitor, bg=BG)
    cards_row2.pack(fill="x", pady=(6, 0))
    for _key, _title in (("jobs", "Jobs, last hour"),
                         ("findings", "Findings"),
                         ("lastjob", "Last job"),
                         ("recon", "Recon budget")):
        _frame, _value = card(cards_row2, _title)
        _frame.pack(side="left", expand=True, fill="both", padx=(0, 6))
        mon_cards[_key] = _value
    mon_cron = label(monitor, "Scheduled jobs: none configured",
                     color=MUTED)
    mon_updates = label(monitor, "Tool updates: daily check has not "
                        "run yet", color=MUTED)
    mon_version = label(monitor, "", color=AMBER)
    mon_version.pack_forget()  # banner takes space only when outdated
    label(monitor, "Activity, last hour (green ok, red failed):",
          color=MUTED)
    activity = tk.Canvas(monitor, height=64, bg=CARD,
                         highlightthickness=0)
    activity.pack(fill="x")
    chips_box = tk.Frame(monitor, bg=BG)
    chips_box.pack(fill="x", pady=(6, 0))
    label(monitor, "Live audit log (newest last):", color=MUTED)
    log_text = tk.Text(monitor, bg=CARD, fg=TEXT, relief="flat",
                       font=("Consolas", 9), height=7, wrap="none")
    log_text.pack(fill="both", expand=True)
    log_text.configure(state="disabled")
    label(monitor, "Tool status:", color=MUTED)
    mon_tools = tk.Frame(monitor, bg=BG)
    mon_tools.pack(fill="x")
    reduced_var = check(monitor, "Reduce motion",
                        value=motion["reduced"])

    def toggle_reduced():
        motion["reduced"] = reduced_var.get()
        draw_gem()
        if not motion["reduced"] and motion["job"] is None:
            gem_tick()
    reduced_var.trace_add("write", lambda *_: toggle_reduced())
    mon_buttons = tk.Frame(monitor, bg=BG)
    mon_buttons.pack(fill="x", pady=(8, 0))
    for col in range(3):
        mon_buttons.columnconfigure(col, weight=1, uniform="mon")
    tk.Button(mon_buttons, text="Refresh now",
              command=lambda: refresh_monitor(),
              bg=CARD, fg=TEXT, activebackground=CARD_HI,
              activeforeground=TEXT, relief="flat",
              font=("Segoe UI", 10), padx=8, pady=8).grid(
                  row=0, column=0, sticky="nsew")
    tk.Button(mon_buttons, text="Hide to background",
              command=lambda: root.withdraw(),
              bg=CARD, fg=TEXT, activebackground=CARD_HI,
              activeforeground=TEXT, relief="flat",
              font=("Segoe UI", 10), padx=8, pady=8).grid(
                  row=0, column=1, sticky="nsew", padx=(8, 0))
    mon_emergency_btn = tk.Button(
        mon_buttons, text="Emergency stop",
        command=emergency_stop_click, bg="#3a1a14", fg="#ffb4a2",
        activebackground="#57251b", activeforeground="#ffb4a2",
        relief="flat", font=("Segoe UI", 10, "bold"), padx=8, pady=8)
    mon_emergency_btn.grid(row=0, column=2, sticky="nsew", padx=(8, 0))
    emergency_buttons.append(mon_emergency_btn)
    label(monitor, "Closing hides the window; the companion "
          "keeps running. Emergency stop stops current jobs "
          "once; nothing stays locked.", color=MUTED)

    def draw_activity(records, frame=6):
        activity.delete("all")
        width = max(activity.winfo_width(), 200)
        height = 64
        buckets = activity_buckets(records, time.time())
        peak = max([b["ok"] + b["fail"] for b in buckets] + [1])
        if not any(b["ok"] + b["fail"] for b in buckets):
            activity.create_line(8, height - 10, width - 8, height - 10,
                                 fill="#24402f")
            activity.create_text(width // 2, height // 2,
                                 text="No activity in the last hour yet",
                                 fill=MUTED, font=("Segoe UI", 10))
            return
        grow = 1.0 if (motion["reduced"] or frame >= 6) else frame / 6.0
        slot = (width - 16) / len(buckets)
        for i, bucket in enumerate(buckets):
            x0 = 8 + i * slot + 2
            x1 = 8 + (i + 1) * slot - 2
            ok_h = (height - 16) * bucket["ok"] / peak * grow
            fail_h = (height - 16) * bucket["fail"] / peak * grow
            base = height - 8
            if ok_h:
                activity.create_rectangle(x0, base - ok_h, x1, base,
                                          fill=GREEN_DARK, outline="")
            if fail_h:
                activity.create_rectangle(
                    x0, base - ok_h - fail_h, x1, base - ok_h,
                    fill=RED, outline="")
            if not (ok_h or fail_h):
                activity.create_rectangle(x0, base - 3, x1, base,
                                          fill="#1c2b21", outline="")
        activity.create_text(width - 8, 8, anchor="e",
                             text="peak %d / 5 min - now" % peak,
                             fill=MUTED, font=("Segoe UI", 8))
        if grow < 1.0 and motion["visible"]:
            root.after(40, lambda: draw_activity(records, frame + 1))

    probe_cache = {"at": 0.0, "tools": None}
    version_cache = {"at": 0.0, "notice": None, "relay": None}

    def refresh_monitor():
        def work():
            from inspecto_companion import refresh_process_path
            from wand_install import (GUI_TOOLS, audit_tail, format_uptime,
                                      load_cron_entries, probe_tool,
                                      summarize_audit)
            refresh_process_path()
            config = load_saved_config() or {}
            audit_path = config.get("auditLog")
            records = audit_tail(audit_path, limit=200)
            summary = summarize_audit(records)
            # Version-probe the tools at most once a minute: chips say
            # "ready" only for binaries proven to run, without
            # spawning 8 processes on every 5s refresh.
            if probe_cache["tools"] is None \
                    or time.time() - probe_cache["at"] > 600:
                probe_cache["tools"] = [probe_tool(n) for n in GUI_TOOLS]
                probe_cache["at"] = time.time()
            tools = probe_cache["tools"]
            cron = cron_summary(load_cron_entries(CONFIG_PATH),
                                time.time())
            from wand_install import (format_update_status,
                                      load_update_state,
                                      update_state_path)
            update_state = load_update_state(
                update_state_path(CONFIG_PATH))
            update_text = format_update_status(
                update_state, bool(config.get("toolAutoUpdate")),
                now=time.time())
            update_bad = bool(update_state
                              and update_state.get("failed"))
            update_waiting = bool(
                update_state and update_state.get("outdated")
                and not update_state.get("updated")
                and not config.get("toolAutoUpdate"))
            relay = config.get("relay") or relay_var.get()
            instance = config.get("instance") or instance_var.get()
            token = os.environ.get("INSPECTO_TOKEN", "") \
                or token_var.get().strip()
            heartbeat, queue_depth = "no token yet", None
            awake = False
            conn = None
            if token:
                try:
                    data = relay_sessions(relay, token, instance)
                    conn = connection_state(data, instance)
                    awake = conn["connected"]
                    if awake:
                        heartbeat = ("online (last seen %ss ago)"
                                     % int(conn["ageSeconds"] or 0))
                        rows = data.get("sessions") \
                            or data.get("instances") or []
                        mine = [r for r in rows if isinstance(r, dict)
                                and (r.get("instance") or r.get("name"))
                                == instance]
                        handler = (mine[0].get("handler") or {}) \
                            if mine else {}
                        queue_depth = handler.get("queueDepth")
                    else:
                        heartbeat = "not connected: %s" % conn["detail"]
                except Exception as exc:
                    heartbeat = "relay unreachable: %s" % exc
            # Version notice: relay manifest, cached (10 min on
            # success, 2 min on failure), failures stay silent.
            notice = version_cache["notice"]
            cache_age = time.time() - version_cache["at"]
            cache_ttl = 600 if version_cache.get("ok") else 120
            if relay and (notice is None or cache_age > cache_ttl
                          or version_cache["relay"] != relay):
                manifest = fetch_version_manifest(relay, token=token)
                notice = version_notice(manifest)
                version_cache.update(at=time.time(), notice=notice,
                                     relay=relay,
                                     ok=manifest is not None)
            uptime = format_uptime(time.time() - started_at)
            events.put(("monitor", {
                "versionNotice": notice or version_notice(None),
                "heartbeat": heartbeat, "awake": awake, "conn": conn if token else None,
                "queue": queue_depth, "uptime": uptime,
                "records": records, "summary": summary, "tools": tools,
                "cron": cron, "updateText": update_text,
                "updateBad": update_bad,
                "updateWaiting": update_waiting,
                "state": monitor_summary(records, time.time()),
                "auditPath": audit_path}))
        threading.Thread(target=work, daemon=True).start()

    def render_monitor(data):
        set_connection(data.get("conn"))
        hb_text, hb_ok = heartbeat_label(data["heartbeat"])
        mon_status.configure(
            text="Heartbeat: %s" % hb_text,
            fg=GREEN if data["awake"] else AMBER)
        queue_txt = data["queue"] if data["queue"] is not None else "-"
        mon_meta.configure(
            text="%d audit records - %s"
                 % (data["summary"]["total"], data["heartbeat"]))
        ready, total_tools = tools_ready(data["tools"])
        mon_cards["heartbeat"].configure(
            text=hb_text, fg=GREEN if hb_ok else AMBER)
        mon_cards["queue"].configure(text=str(queue_txt))
        mon_cards["tools"].configure(
            text="%d of %d" % (ready, total_tools),
            fg=GREEN if ready == total_tools and total_tools else TEXT)
        mon_cards["uptime"].configure(text=data["uptime"])
        state = data["state"]
        mon_cards["jobs"].configure(
            text="%d (%d ok)" % (state["jobsHour"], state["okHour"])
            if state["jobsHour"] else "0",
            fg=RED if state["failHour"] else TEXT)
        mon_cards["findings"].configure(text=str(state["findings"]))
        if state["lastLabel"]:
            mon_cards["lastjob"].configure(
                text="%s - %s ago" % (state["lastLabel"],
                                      format_age(state["lastAgeSec"])),
                fg=GREEN if state["lastOk"] else RED)
        else:
            mon_cards["lastjob"].configure(text="none yet", fg=MUTED)
        recon = state["lastRecon"]
        if recon:
            mon_cards["recon"].configure(
                text="%s %s/%s" % (recon["preset"] or "recon",
                                   recon["spent"], recon["eventBudget"]))
        else:
            mon_cards["recon"].configure(text="no recon yet", fg=MUTED)
        cron = data["cron"]
        if cron["total"]:
            due = cron["nextDueInSec"]
            due_txt = ("due now" if due is not None and due <= 0
                       else "next in %s" % format_age(due)
                       if due is not None else "none enabled")
            last_txt = (" - last %s %s" % (cron["lastName"],
                                           "ok" if cron["lastOk"]
                                           else "failed")
                        if cron["lastName"] else "")
            mon_cron.configure(
                text="Scheduled jobs: %d of %d enabled - %s%s"
                     % (cron["enabled"], cron["total"], due_txt, last_txt))
        else:
            mon_cron.configure(
                text="Scheduled jobs: none configured")
        mon_updates.configure(
            text=data.get("updateText") or "Tool updates: unknown",
            fg=RED if data.get("updateBad")
            else AMBER if data.get("updateWaiting") else MUTED)
        notice = data.get("versionNotice") or {}
        mon_version.configure(
            text=notice.get("text") or "", fg=AMBER)
        if notice.get("text"):
            if not mon_version.winfo_ismapped():
                mon_version.pack(anchor="w", pady=(2, 2),
                                 after=mon_updates)
            # Banner lines come out of the audit log's height so the
            # tool chips stay on screen.
            log_text.configure(height=5)
        else:
            mon_version.pack_forget()
            log_text.configure(height=7)
        draw_activity(data["records"])
        for widget in chips_box.winfo_children():
            widget.destroy()
        for chip in data["summary"]["chips"]:
            tk.Label(chips_box, text=chip["label"],
                     bg=CARD_HI if chip["ok"] else "#3a1a14",
                     fg=GREEN if chip["ok"] else RED,
                     font=("Segoe UI", 9, "bold"), padx=8, pady=3).pack(
                         side="left", padx=(0, 6), pady=2)
        log_text.configure(state="normal")
        log_text.delete("1.0", "end")
        if not data["records"]:
            log_text.insert("end", "No audit records yet (%s). Run Setup "
                            "first, then commands will appear here."
                            % (data["auditPath"] or "no config"))
        for rec in data["records"][-60:]:
            stamp = time.strftime("%H:%M:%S", time.localtime(rec["ts"])) \
                if isinstance(rec.get("ts"), (int, float)) else "--:--:--"
            label_txt = rec.get("tool") or rec.get("profile") \
                or rec.get("kind") or rec.get("action") or "job"
            log_text.insert(
                "end", "%s  %-14s exit=%s\n"
                % (stamp, str(label_txt)[:14], rec.get("exitCode")))
        log_text.see("end")
        log_text.configure(state="disabled")
        for widget in mon_tools.winfo_children():
            widget.destroy()
        for idx, tool in enumerate(data["tools"]):
            ready = tool.get("verified", tool["installed"])
            tk.Label(mon_tools,
                     text="%s %s" % (tool["tool"],
                                     "ready" if ready
                                     else "broken" if tool.get("found")
                                     else "missing"),
                     bg="#0a2e1a" if ready else "#2a1d10",
                     fg=GREEN if ready else AMBER,
                     font=("Segoe UI", 9, "bold"), padx=6, pady=3).grid(
                         row=idx // 4, column=idx % 4, sticky="ew",
                         padx=(0, 6), pady=2)
        for col in range(4):
            mon_tools.columnconfigure(col, weight=1)

    # ---- Tools tab ---------------------------------------------------------
    tools_page = pages["tools"]
    label(tools_page, "Tick tools, press Install. Installed tools are "
          "skipped, failures reported per tool. Scroll the list.",
          color=MUTED)
    tools_summary = tk.Frame(tools_page, bg=CARD, padx=12, pady=7)
    tools_summary.pack(fill="x", pady=(6, 6))
    # Two columns, full width: state on the left, the selected
    # count on the right - never a left-clustered card.
    tools_summary.columnconfigure(0, weight=1)
    tools_summary.columnconfigure(1, weight=0)
    tools_summary_text = tk.Label(
        tools_summary, text="Checking tools...", bg=CARD, fg=TEXT,
        font=("Segoe UI", 12, "bold"), anchor="w")
    tools_summary_text.grid(row=0, column=0, sticky="ew")
    tools_selected_text = tk.Label(
        tools_summary, text="", bg=CARD, fg=MINT,
        font=("Segoe UI", 11, "bold"), anchor="e")
    tools_selected_text.grid(row=0, column=1, sticky="e", padx=(12, 0))
    tools_progress = tk.Canvas(tools_summary, height=10, bg="#12241a",
                               highlightthickness=0)
    tools_progress.grid(row=1, column=0, columnspan=2, sticky="ew",
                        pady=(7, 0))
    # Select all / deselect all toolbar, count on the right.
    tools_toolbar = tk.Frame(tools_page, bg=BG)
    tools_toolbar.pack(fill="x", pady=(0, 4))
    tools_toolbar.columnconfigure(2, weight=1)
    select_all_button = tk.Button(
        tools_toolbar, text="Select all", bg=CARD, fg=TEXT,
        relief="flat", font=("Segoe UI", 10, "bold"), padx=14, pady=6,
        command=lambda: set_all_tools(True))
    select_all_button.grid(row=0, column=0, sticky="w")
    deselect_all_button = tk.Button(
        tools_toolbar, text="Deselect all", bg=CARD, fg=TEXT,
        relief="flat", font=("Segoe UI", 10), padx=14, pady=6,
        command=lambda: set_all_tools(False))
    deselect_all_button.grid(row=0, column=1, sticky="w", padx=(8, 0))
    tk.Label(tools_toolbar,
             text="Selection is saved automatically",
             bg=BG, fg=MUTED, font=("Segoe UI", 9),
             anchor="e").grid(row=0, column=2, sticky="e")

    # asnmap PDCP onboarding: clear missing-key state, free-key
    # link, masked paste field, save + real verify. Full-width
    # two-row card; status/action left, entry/actions right.
    pdcp_card = tk.Frame(tools_page, bg=CARD, padx=12, pady=8)
    pdcp_card.pack(fill="x", pady=(2, 6))
    pdcp_card.columnconfigure(0, weight=1)
    pdcp_card.columnconfigure(1, weight=2)
    pdcp_status = tk.Label(
        pdcp_card, text="Checking PDCP key...", bg=CARD, fg=TEXT,
        font=("Segoe UI", 10, "bold"), anchor="w", justify="left",
        wraplength=300)
    pdcp_status.grid(row=0, column=0, rowspan=2, sticky="ew",
                     padx=(0, 12))
    pdcp_status.bind(
        "<Configure>",
        lambda e: pdcp_status.configure(
            wraplength=max(150, e.width - 4)))
    pdcp_entry = tk.Entry(
        pdcp_card, bg=CARD_HI, fg=TEXT, relief="flat",
        insertbackground=TEXT, show="*",
        font=("Consolas", 10))
    pdcp_entry.grid(row=0, column=1, sticky="ew", ipady=6)
    pdcp_actions = tk.Frame(pdcp_card, bg=CARD)
    pdcp_actions.grid(row=1, column=1, sticky="ew", pady=(6, 0))
    pdcp_actions.columnconfigure(0, weight=1)
    pdcp_actions.columnconfigure(1, weight=1)

    def refresh_pdcp_status():
        configured, message = pdcp_key_status()
        pdcp_status.configure(
            text=("asnmap PDCP key: configured" if configured
                  else "asnmap PDCP key: missing") + "\n" + message,
            fg=GREEN if configured else AMBER)
        return configured

    def open_pdcp_key_page():
        import webbrowser
        webbrowser.open(PDCP_API_KEY_URL)

    def save_and_verify_pdcp():
        key = pdcp_entry.get().strip()
        if not key:
            configured, _message = pdcp_key_status()
            if configured:
                pdcp_status.configure(
                    text="asnmap PDCP key: configured\n"
                         "Paste a new key to replace it.",
                    fg=GREEN)
            else:
                pdcp_status.configure(
                    text="asnmap PDCP key: missing\n"
                         "Paste the free key first.", fg=AMBER)
            return
        pdcp_save_button.configure(state="disabled",
                                   text="Verifying...")
        pdcp_status.configure(
            text="Saving and verifying PDCP key...", fg=TEXT)

        def work():
            try:
                save_pdcp_api_key(key)
                ok, message = verify_pdcp_api_key(key)
            except Exception as exc:
                ok, message = False, str(exc)
            events.put(("pdcp", ok, message))
        threading.Thread(target=work, daemon=True).start()

    pdcp_get_button = tk.Button(
        pdcp_actions, text="Get free key", bg=CARD_HI, fg=MINT,
        relief="flat", font=("Segoe UI", 10, "bold"), pady=6,
        command=open_pdcp_key_page)
    pdcp_get_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))
    pdcp_save_button = tk.Button(
        pdcp_actions, text="Save & verify", bg=GREEN_DARK, fg=TEXT,
        relief="flat", font=("Segoe UI", 10, "bold"), pady=6,
        command=save_and_verify_pdcp)
    pdcp_save_button.grid(row=0, column=1, sticky="ew", padx=(4, 0))
    refresh_pdcp_status()

    # Pinned footer first (bottom): consent + log + Install stay visible
    # no matter how many tools the list holds. The list itself scrolls
    # in the middle area between summary and footer.
    tools_footer = tk.Frame(tools_page, bg=BG)
    tools_footer.pack(side="bottom", fill="x")
    tools_scroll_frame = tk.Frame(tools_page, bg=BG)
    tools_scroll_frame.pack(fill="both", expand=True)
    tools_canvas = tk.Canvas(tools_scroll_frame, bg=BG,
                             highlightthickness=0)
    tools_scrollbar = tk.Scrollbar(tools_scroll_frame, orient="vertical",
                                   command=tools_canvas.yview)
    tools_canvas.configure(yscrollcommand=tools_scrollbar.set)
    tools_scrollbar.pack(side="right", fill="y")
    tools_canvas.pack(side="left", fill="both", expand=True)
    tools_list = tk.Frame(tools_canvas, bg=BG)
    _tools_window = tools_canvas.create_window(
        (0, 0), window=tools_list, anchor="nw")
    tools_list.bind(
        "<Configure>",
        lambda _e: tools_canvas.configure(
            scrollregion=tools_canvas.bbox("all")))
    tools_canvas.bind(
        "<Configure>",
        lambda e: tools_canvas.itemconfigure(_tools_window, width=e.width))

    def _tools_wheel(event):
        if not tools_page.winfo_ismapped():
            return
        delta = getattr(event, "delta", 0)
        if delta:
            tools_canvas.yview_scroll(-1 if delta > 0 else 1, "units")
        elif getattr(event, "num", None) == 4:
            tools_canvas.yview_scroll(-1, "units")
        elif getattr(event, "num", None) == 5:
            tools_canvas.yview_scroll(1, "units")
    tools_canvas.bind_all("<MouseWheel>", _tools_wheel)
    tools_canvas.bind_all("<Button-4>", _tools_wheel)
    tools_canvas.bind_all("<Button-5>", _tools_wheel)
    tool_vars = {}
    tool_rows = {}

    def refresh_tools():
        def work():
            from inspecto_companion import refresh_process_path
            from wand_install import GUI_TOOLS, probe_tool
            refresh_process_path()
            tools = [probe_tool(n) for n in GUI_TOOLS]
            probe_cache["tools"] = tools
            probe_cache["at"] = time.time()
            events.put(("tools", tools))
        threading.Thread(target=work, daemon=True).start()

    from inspecto_companion import TOOL_PROFILES
    from wand_install import GUI_TOOLS
    # Restore the owner's saved selection (defaults on first run).
    restored_selection = set(load_tool_selection(
        tools_state_path(CONFIG_PATH), GUI_TOOLS))
    selection_guard = {"restoring": True}
    tool_checks = {}

    def selected_tool_names():
        return [n for n in GUI_TOOLS if tool_vars[n].get()]

    def refresh_selection_label():
        count = len(selected_tool_names())
        tools_selected_text.configure(
            text="%d of %d selected" % (count, len(GUI_TOOLS)))

    def persist_selection(*_args):
        if selection_guard["restoring"]:
            return
        save_tool_selection(tools_state_path(CONFIG_PATH),
                            selected_tool_names(), GUI_TOOLS)
        refresh_selection_label()

    def set_all_tools(selected):
        if install_state["running"]:
            tools_say("Busy - selection unlocks when the install "
                      "finishes.")
            return
        state = apply_selection(GUI_TOOLS, selected)
        selection_guard["restoring"] = True
        try:
            for tool_name, value in state.items():
                tool_vars[tool_name].set(value)
        finally:
            selection_guard["restoring"] = False
        persist_selection()

    for name in GUI_TOOLS:
        row = tk.Frame(tools_list, bg=CARD, padx=8, pady=2)
        row.pack(fill="x", pady=2)
        var = tk.BooleanVar(value=name in restored_selection)
        tool_vars[name] = var
        var.trace_add("write", persist_selection)
        check_btn = tk.Checkbutton(
            row, text=name, variable=var, bg=CARD, fg=TEXT,
            selectcolor=CARD_HI, activebackground=CARD,
            activeforeground=TEXT,
            font=("Segoe UI", 10, "bold"), width=16,
            anchor="w")
        check_btn.pack(side="left")
        tool_checks[name] = check_btn
        profile = TOOL_PROFILES[name]
        if profile.get("category") == "re":
            cap = "local RE"
        elif profile.get("rateMax"):
            cap = "cap %s/s" % profile["rateMax"]
        else:
            cap = "callback listener"
        tk.Label(row, text="via %s - %s"
                 % ("/".join(sorted(profile["install"]))
                    or "detect-only", cap),
                 bg=CARD, fg=MUTED, font=("Segoe UI", 8)).pack(
                     side="left", padx=(4, 0))
        state = tk.Label(row, text="checking...", bg=CARD_HI, fg=MUTED,
                         font=("Segoe UI", 8, "bold"), padx=6, pady=2,
                         width=20, anchor="center")
        state.pack(side="right")
        tool_rows[name] = state
    selection_guard["restoring"] = False
    refresh_selection_label()

    consent_var = check(
        tools_footer,
        "I allow Wand to install these tools (setup profile consent)",
        value=False)
    tools_log = tk.Text(tools_footer, bg=CARD, fg=TEXT, relief="flat",
                        font=("Consolas", 9), height=3, wrap="word")
    tools_log.pack(fill="x", pady=(6, 0))
    tools_log.configure(state="disabled")

    def tools_say(line):
        tools_log.configure(state="normal")
        tools_log.insert("end", line + "\n")
        tools_log.see("end")
        tools_log.configure(state="disabled")

    # Install progress card, pinned in the footer above the log:
    # detail left, overall percent right, bar full width. Percent
    # counts finished tools only; the running tool pulses inside
    # its own slice because the installer reports no byte percent.
    install_card = tk.Frame(tools_footer, bg=CARD, padx=12, pady=7)
    install_card.pack(fill="x", pady=(8, 0))
    install_card.columnconfigure(0, weight=1)
    install_card.columnconfigure(1, weight=0)
    install_detail = tk.Label(
        install_card, text="No install running", bg=CARD, fg=MUTED,
        font=("Segoe UI", 10, "bold"), anchor="w")
    install_detail.grid(row=0, column=0, sticky="ew")
    install_percent = tk.Label(
        install_card, text="0%", bg=CARD, fg=MINT,
        font=("Segoe UI", 14, "bold"), anchor="e")
    install_percent.grid(row=0, column=1, sticky="e", padx=(12, 0))
    install_bar = tk.Canvas(install_card, height=12, bg="#12241a",
                            highlightthickness=0)
    install_bar.grid(row=1, column=0, columnspan=2, sticky="ew",
                     pady=(6, 0))

    install_state = {"running": False, "total": 0, "completed": 0,
                     "currentName": None, "pulse": 0, "pulseJob": None,
                     "chipsLocked": set()}

    CHIP_COLORS = {
        "queued": ("#1c2b21", MUTED),
        "installing": ("#0a2e1a", MINT),
        "done": ("#0a2e1a", GREEN),
        "failed": ("#3a1a14", RED),
    }

    def set_tool_chip(name, status):
        text, kind = tool_chip_state(status)
        bg, fg = CHIP_COLORS[kind]
        if name in tool_rows:
            tool_rows[name].configure(text=text, bg=bg, fg=fg)

    def draw_install_bar():
        import math
        install_bar.delete("all")
        width = max(install_bar.winfo_width(), 200)
        height = 12
        progress = install_progress(install_state["total"],
                                    install_state["completed"],
                                    install_state["currentName"])
        done_w = width * progress["fraction"]
        if done_w:
            install_bar.create_rectangle(0, 0, done_w, height,
                                         fill=GREEN, outline="")
        if progress["current"] is not None and progress["total"]:
            # Indeterminate pulse inside the running tool's slice:
            # motion without inventing a byte percentage.
            slice_w = width / progress["total"]
            if motion["reduced"]:
                install_bar.create_rectangle(
                    done_w + 1, 1, done_w + slice_w - 1, height - 1,
                    outline=MINT, width=1)
            else:
                phase = 0.5 + 0.5 * math.sin(install_state["pulse"]
                                             * 0.55)
                pulse_w = slice_w * (0.25 + 0.7 * phase)
                # Thin stripe, not full-height fill: full height
                # means finished, the stripe only means "working".
                install_bar.create_rectangle(
                    done_w, 4, done_w + pulse_w, height - 4,
                    fill="#4ade80" if phase > 0.5 else GREEN_DARK,
                    outline="")
        install_percent.configure(text="%d%%" % progress["percent"])
        return progress

    def pulse_install_bar():
        install_state["pulseJob"] = None
        if not install_state["running"]:
            draw_install_bar()
            return
        install_state["pulse"] += 1
        draw_install_bar()
        if not motion["reduced"]:
            install_state["pulseJob"] = root.after(
                120, pulse_install_bar)

    def render_install_progress(total, completed, current_name,
                                detail=None):
        install_state.update(total=total, completed=completed,
                             currentName=current_name)
        progress = draw_install_bar()
        install_detail.configure(
            text=detail or progress["label"],
            fg=TEXT if install_state["running"] else MUTED)
        if install_state["running"] \
                and install_state["pulseJob"] is None \
                and not motion["reduced"]:
            pulse_install_bar()

    def set_selection_locked(locked):
        state = "disabled" if locked else "normal"
        select_all_button.configure(state=state)
        deselect_all_button.configure(state=state)
        for check_btn in tool_checks.values():
            check_btn.configure(state=state)

    install_bar.bind("<Configure>", lambda _e: draw_install_bar())
    draw_install_bar()

    def install_tools():
        if install_state["running"]:
            tools_say("An install is already running - watch the log.")
            return
        names = [n for n, v in tool_vars.items() if v.get()]
        if not names:
            tools_say("Tick at least one tool first.")
            return
        if not consent_var.get():
            tools_say("Tick the consent box first - Wand never installs "
                      "heavy tools silently.")
            return
        install_state["running"] = True
        install_state["chipsLocked"] = set(names)
        set_selection_locked(True)
        install_button.configure(state="disabled", bg=CARD_HI, fg=MUTED,
                                 text="INSTALLING - LIVE LOG ABOVE")
        for queued_name in names:
            set_tool_chip(queued_name, "queued")
        render_install_progress(len(names), 0, names[0])
        tools_say("Installing: %s" % ", ".join(names))

        def work():
            # One ensure_tools call per tool, in queue order, so
            # completed count, current x/y and per-tool chips are
            # measured facts - never estimated from log lines.
            from wand_install import ensure_tools, install_summary
            results = []
            try:
                for index, name in enumerate(names):
                    events.put(("tools-chip", name, "installing"))
                    events.put(("tools-progress", len(names), index,
                                name, None))
                    try:
                        batch = ensure_tools(
                            [name], consent=True,
                            progress=lambda tool, msg: events.put(
                                ("tools-log", "%s: %s" % (tool, msg))))
                    except Exception as exc:
                        batch = [{"tool": name, "status": "failed",
                                  "detail": "install crashed: %s"
                                            % exc}]
                    res = batch[0] if batch else {
                        "tool": name, "status": "failed",
                        "detail": "installer returned no result"}
                    results.append(res)
                    line = "%s -> %s" % (res["tool"], res["status"])
                    if res.get("version"):
                        line += " (%s)" % res["version"]
                    elif res.get("detail"):
                        line += " (%s)" % res["detail"]
                    events.put(("tools-log", line))
                    events.put(("tools-chip", name, res["status"]))
                    done_count = sum(
                        1 for r in results
                        if tool_chip_state(r["status"])[1] == "done")
                    failed_count = len(results) - done_count
                    finished = index + 1
                    detail = None
                    if finished == len(names):
                        detail = ("Finished %d of %d tools - %d done, "
                                  "%d failed"
                                  % (finished, len(names), done_count,
                                     failed_count))
                    events.put(("tools-progress", len(names), finished,
                                names[finished]
                                if finished < len(names) else None,
                                detail))
                events.put(("tools-log",
                            "Done: " + install_summary(results) + "."))
            except Exception as exc:
                events.put(("tools-log", "Install crashed: %s" % exc))
            finally:
                events.put(("tools-done", None))
                refresh_tools()
        threading.Thread(
            target=lambda: run_in_stop_scope(work),
            daemon=True).start()

    install_row = tk.Frame(tools_footer, bg=BG)
    install_row.pack(fill="x", pady=(8, 0))
    # Proportional grid: pack let the side buttons clip their
    # labels at narrow widths; the row always spans full width.
    install_row.columnconfigure(0, weight=5)
    install_row.columnconfigure(1, weight=2)
    install_row.columnconfigure(2, weight=2)
    install_button = hover(
        tk.Button(install_row, text="INSTALL SELECTED TOOLS",
                  command=install_tools, bg=GREEN, fg="#06280f",
                  activebackground="#4ade80", relief="flat",
                  font=("Segoe UI", 11, "bold"), padx=8, pady=10),
        GREEN, "#4ade80")
    install_button.grid(row=0, column=0, sticky="ew")
    def manual_recheck():
        install_state["chipsLocked"] = set()
        refresh_pdcp_status()
        refresh_tools()
    tk.Button(install_row, text="Re-check", command=manual_recheck,
              bg=CARD, fg=TEXT, relief="flat", font=("Segoe UI", 10),
              padx=6, pady=10).grid(row=0, column=2, sticky="ew",
                                    padx=(8, 0))

    def check_updates_now():
        if install_state["running"]:
            tools_say("Busy - wait for the current job to finish.")
            return
        install_state["running"] = True
        set_selection_locked(True)
        install_detail.configure(
            text="Checking tool updates - progress unknown", fg=TEXT)
        install_percent.configure(text="--%")
        auto = bool(auto_update_var.get())
        tools_say("Checking tool versions against latest upstream"
                  "%s..." % (" (auto-update on)" if auto else ""))

        def work():
            from wand_install import (run_tool_update,
                                      update_state_path)
            try:
                state = run_tool_update(
                    auto_update=auto,
                    progress=lambda tool, msg: events.put(
                        ("tools-log", "%s: %s" % (tool, msg))),
                    state_path=update_state_path(CONFIG_PATH))
                events.put(("tools-log", "Update scan: %s."
                            % state["summary"]))
            except Exception as exc:
                events.put(("tools-log",
                            "Update scan crashed: %s" % exc))
            finally:
                events.put(("tools-done", None))
                refresh_tools()
        threading.Thread(
            target=lambda: run_in_stop_scope(work),
            daemon=True).start()
    tk.Button(install_row, text="Check updates", command=check_updates_now,
              bg=CARD, fg=TEXT, relief="flat", font=("Segoe UI", 10),
              padx=6, pady=10).grid(row=0, column=1, sticky="ew",
                                    padx=(8, 0))

    # ---- event pump + periodic monitor refresh -----------------------------
    build_watch = {"next": 0.0, "promptedHash": None,
                   "restarting": False}

    def gui_busy():
        return bool(install_state.get("running")
                    or stopping.get("active"))

    def self_restart_gui(message):
        """Spawn the on-disk build and exit, releasing the lock.
        The child waits for the handoff instead of showing us."""
        if build_watch["restarting"]:
            return False
        if getattr(sys, "frozen", False):
            cmd = [sys.executable]
        else:
            cmd = [windowless_python(), GUI_SOURCE_PATH]
        if start_tab == "monitor":
            cmd.append("--monitor")
        cmd.append("--handoff-wait")
        env = dict(os.environ)
        env["INSPECTO_WAND_HANDOFF_FROM"] = GUI_BUILD_STAMP
        try:
            subprocess.Popen(cmd, env=env,
                             stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL,
                             **_hidden_kwargs())
        except Exception:
            say(message + " Auto-restart failed to launch; close "
                "this window and reopen Wand.", ok=False)
            return False
        build_watch["restarting"] = True
        say(message, ok=None)
        root.after(300, root.destroy)
        return True

    def check_disk_build():
        now = time.time()
        if now < build_watch["next"] or build_watch["restarting"]:
            return
        build_watch["next"] = now + 2.0
        # A newer launch asked this window to yield.
        request = read_gui_restart()
        if request and request.get("targetPid") == os.getpid() and \
                request.get("requestedHash") != \
                RUNNING_GUI_IDENTITY.get("sourceHash"):
            clear_gui_restart()
            if gui_busy():
                say("A newer Wand build (%s) was launched, but an "
                    "install/stop is running in this window "
                    "(build %s). Finish it, then close and reopen "
                    "Wand." % (request.get("requestedBuildStamp"),
                               GUI_BUILD_STAMP), ok=False)
            else:
                build_watch["restarting"] = True
                root.destroy()
            return
        state = disk_build_state()
        if state["action"] == "none":
            return
        disk_hash = (state["disk"] or {}).get("sourceHash")
        if state["action"] == "restart" and not gui_busy():
            self_restart_gui(state["message"])
        elif build_watch["promptedHash"] != disk_hash:
            build_watch["promptedHash"] = disk_hash
            extra = (" Auto-restart is waiting until the current "
                     "install/stop finishes."
                     if state["action"] == "restart" else "")
            say(state["message"] + extra, ok=False)
            subtitle.configure(fg=AMBER)

    def pump():
        try:
            while True:
                event = events.get_nowait()
                kind = event[0]
                if kind == "say":
                    say(event[1], ok=event[2])
                elif kind == "awake":
                    set_awake(event[1])
                elif kind == "connection":
                    set_connection(event[1])
                elif kind == "monitor":
                    render_monitor(event[1])
                elif kind == "pdcp":
                    pdcp_save_button.configure(
                        state="normal", text="Save & verify")
                    if event[1]:
                        pdcp_entry.delete(0, "end")
                    pdcp_status.configure(
                        text=("asnmap PDCP key: configured\n"
                              if event[1] else
                              "asnmap PDCP key: check failed\n")
                        + event[2],
                        fg=GREEN if event[1] else RED)
                    tools_say(event[2])
                elif kind == "tools-done":
                    install_state["running"] = False
                    set_selection_locked(False)
                    draw_install_bar()
                    install_button.configure(
                        state="normal", bg=GREEN, fg="#06280f",
                        text="INSTALL SELECTED TOOLS")
                elif kind == "tools-chip":
                    set_tool_chip(event[1], event[2])
                elif kind == "tools-progress":
                    render_install_progress(event[1], event[2],
                                            event[3], event[4])
                elif kind == "tools":
                    for tool in event[1]:
                        # Done/failed chips from the last install
                        # run stay until the next run or a manual
                        # Re-check - the auto re-probe must not
                        # erase a failure the owner has not seen.
                        if tool["tool"] in install_state["chipsLocked"]:
                            continue
                        tool_rows[tool["tool"]].configure(
                            text=tool_state_label(tool),
                            bg="#0a2e1a" if tool["installed"] else "#2a1d10",
                            fg=GREEN if tool["installed"] else AMBER)
                    ready, total_tools = tools_ready(event[1])
                    tools_summary_text.configure(
                        text="%d of %d tools installed"
                             % (ready, total_tools),
                        fg=GREEN if ready == total_tools else TEXT)
                    tools_progress.delete("all")
                    width = max(tools_progress.winfo_width(), 200)
                    frac = ready / total_tools if total_tools else 0
                    if frac:
                        tools_progress.create_rectangle(
                            0, 0, width * frac, 10, fill=GREEN, outline="")
                elif kind == "tools-log":
                    tools_say(event[1])
                elif kind == "emergency-stop-done":
                    stopping["active"] = False
                    for btn in emergency_buttons:
                        btn.configure(state="normal",
                                      text="Emergency stop")
                    refresh_lock_label()
                    say(event[1], ok=event[2])
        except queue.Empty:
            pass
        # A second launch asked us to come forward.
        try:
            show_file = gui_show_path()
            if os.path.exists(show_file):
                os.remove(show_file)
                root.deiconify()
                root.lift()
                root.focus_force()
        except OSError:
            pass
        check_disk_build()
        root.after(150, pump)

    def monitor_loop():
        if pages["monitor"].winfo_ismapped():
            refresh_monitor()
        root.after(5000, monitor_loop)

    root.protocol("WM_DELETE_WINDOW", root.withdraw)

    def background_poll():
        """Lightweight truth check every 10s, any tab, even hidden:
        one /sessions call, no tool probes, no windows."""
        def work():
            config = load_saved_config() or {}
            relay = config.get("relay") or relay_var.get().strip()
            instance = config.get("instance") or instance_var.get()
            token = live_env_token() or token_var.get().strip()
            if not relay or not token:
                return
            try:
                data = relay_sessions(relay, token, instance)
                events.put(("connection",
                            connection_state(data, instance)))
            except Exception:
                events.put(("connection", None))
        threading.Thread(target=work, daemon=True).start()
        root.after(10000, background_poll)

    saved = load_saved_config()
    if saved:
        # Restore toggles; persist trace rewrites identical values.
        update_check_var.set(saved.get("toolUpdateCheck", True))
        auto_update_var.set(saved.get("toolAutoUpdate", True))
        instance_var.set(saved.get("instance") or "companion-main")
        relay_var.set(saved.get("relay") or DEFAULT_RELAY)
        if saved.get("fences"):
            work_var.set(saved["fences"][0].replace("/", "\\"))
        gen_snapshot["relay"] = relay_var.get()
        gen_snapshot["instance"] = instance_var.get()
        say("Saved config found. Header shows the real connection "
            "state; CONNECT restarts the companion.", ok=None)
    if os.path.exists(lock_path(CONFIG_PATH)):
        # Legacy file only - it blocks nothing; CONNECT deletes it.
        say("Legacy INSPECTO-KILL file found - it blocks nothing; "
            "CONNECT deletes it.", ok=None)
    draw_gem()
    show_tab(start_tab)
    pump()
    root.after(1000, background_poll)
    root.after(5000, monitor_loop)
    if not motion["reduced"]:
        gem_tick()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
