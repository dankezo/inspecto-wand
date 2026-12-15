#!/usr/bin/env python3
"""Inspecto Wand - Agent Inspecto native companion (Tier 5 + 7).

A small stdlib-only agent that runs on Danny's machine (Windows) or in a
cloud box (Linux) and plugs into the SAME Inspecto relay/protocol as the
browser extension. It gives any agent (Rem, Codex, a plain chat wired to
MCP) a machine layer: allowlisted command execution, job protocol with
streaming progress and artifact return, fenced file push/pull, and a lab
manager (Docker / Hyper-V / VirtualBox / plain process).

Safety model (default deny):
- Exec only through named allowlist PROFILES in the local config. A command
  must match an allowed argv prefix in the requested profile.
- File and cwd access only inside configured FENCE directories.
- Every job writes a local audit line (argv hash, exit code, duration).
  Environment VALUES are never logged.
- Emergency stop (GUI button) is ONE-SHOT: it stops the jobs and
  subprocesses running right now, cancels queued commands, and
  leaves nothing latched - the next command runs normally.
- There is NO persistent lock/kill latch (owner order 2026-12-15:
  safeguard lowest, local full capability). A legacy `INSPECTO-KILL`
  file is ignored and deleted on startup/CONNECT; `locked` and
  `killSwitched` survive only as always-false compat fields.
  Token auth, audit logging and rate caps stay.
- Politeness: on Windows, reports owner idle seconds in heartbeat so
  schedulers can defer heavy jobs while Danny is active.

Config (JSON, default ~/.inspecto-companion.json):
{
  "relay": "https://your-relay.example.com/bridge",
  "instance": "companion-main",
  "fences": ["C:/inspecto-work"],
  "profiles": {"dev": [["git"], ["python"], ["npm","test"]],
               "lab": [["docker"], ["wsl"]]},
  "auditLog": "C:/inspecto-work/companion-audit.jsonl"
}
Token comes from env INSPECTO_TOKEN (never the config file, never argv).
"""
import base64
import datetime
import glob as globmod
import hashlib
import json
import os
import queue as _queue
import re
import platform
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import tarfile
import io

VERSION = "3.10.0"

CREATE_NO_WINDOW = 0x08000000


class _HiddenStartupInfo:
    """STARTUPINFO stand-in off Windows (tests simulate nt flags)."""
    def __init__(self):
        self.dwFlags = 0
        self.wShowWindow = 0


def hidden_process_kwargs(os_name=None):
    """Subprocess kwargs that never flash a console window.

    The GUI/companion run under pythonw (no console of their own), so
    every console child (tool probes, winget, pip, setx, powershell)
    would otherwise pop its own black window - Danny 2026-12-15:
    "opens too many windows, looks hacked". CREATE_NO_WINDOW plus a
    hidden STARTUPINFO keeps all of it in the background; output is
    still captured through pipes exactly as before.
    """
    if (os_name or os.name) != "nt":
        return {}
    startupinfo = None
    factory = getattr(subprocess, "STARTUPINFO", None)
    if factory is not None:
        try:
            startupinfo = factory()
        except Exception:
            startupinfo = None
    if startupinfo is None:
        startupinfo = _HiddenStartupInfo()
    startupinfo.dwFlags |= getattr(subprocess, "STARTF_USESHOWWINDOW", 1)
    startupinfo.wShowWindow = 0  # SW_HIDE
    return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW",
                                     CREATE_NO_WINDOW),
            "startupinfo": startupinfo}

MAX_OUTPUT = 200_000
MAX_ARTIFACT = 2_000_000

# --------------------------------------------------------------------------
# Emergency stop (one-shot) - and NO persistent lock latch.
# Danny 2026-12-15: Emergency stop is an EVENT, not a state - one
# click stops what is running now and the companion is immediately
# ready again. The old button toggled the INSPECTO-KILL file, so a
# second click was needed to re-enable and a forgotten latch left
# killSwitched true after reconnect (live: an old 3.8.5 companion
# kept reporting killSwitched=true after the new build installed).
# Final order same day: safeguard lowest / local full capability -
# the Lock companion latch is REMOVED entirely. INSPECTO-KILL is a
# legacy file only: ignored, and deleted on startup and CONNECT.
# `locked`/`killSwitched` remain as always-false compat fields so
# older clients do not break. Now:
#   * every subprocess the companion (or the GUI's installer) spawns
#     registers in a thread-safe ProcessRegistry;
#   * emergency_stop() bumps a generation counter, terminates the
#     registered process trees, and queued commands stamped with an
#     older generation cancel before execution. Work submitted
#     AFTER the stop carries the new generation and runs normally -
#     nothing is latched, no file is created;
#   * multi-step work (job steps, recon expansions, install routes)
#     runs inside a generation scope: once the generation moves,
#     the next step refuses instead of starting fresh work.
# The GUI is a separate process, so it signals the companion with a
# stop-request file and the companion answers with an ack file
# carrying the stopped counts (see Companion.start_stop_watcher).
# --------------------------------------------------------------------------
LEGACY_LOCK_FILENAME = "INSPECTO-KILL"
LOCK_FILENAME = LEGACY_LOCK_FILENAME  # legacy name; never a latch now
STOP_REQUEST_FILENAME = ".inspecto-wand-stop-request.json"
STOP_ACK_FILENAME = ".inspecto-wand-stop-ack.json"


class EmergencyStoppedError(ValueError):
    """Raised in work that was running/queued when the owner hit
    Emergency stop. A ValueError so existing dispatch error paths
    report it like any other refused command."""


def _signal_process_tree(proc, force=False):
    """Signal a process AND its children. Windows: taskkill /T
    (hidden, no console flash). POSIX: children are spawned in
    their own session, so the process group is exactly the tree;
    never signal our own group."""
    if proc.poll() is not None:
        return False
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL, capture_output=True,
                timeout=10, **hidden_process_kwargs())
            return True
        except Exception:
            pass
        try:
            proc.kill()
            return True
        except OSError:
            return False
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = None
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        if pgid is not None and pgid != os.getpgid(0):
            os.killpg(pgid, sig)
        elif force:
            proc.kill()
        else:
            proc.terminate()
        return True
    except OSError:
        return False


def terminate_process_trees(procs, grace_sec=3.0):
    """Terminate every proc's tree: signal all first (so grace
    periods overlap), then force-kill survivors. Returns how many
    were actually signalled while alive."""
    live = [p for p in procs if p.poll() is None]
    signalled = sum(1 for p in live if _signal_process_tree(p))
    deadline = time.time() + max(0.0, grace_sec)
    for proc in live:
        remaining = deadline - time.time()
        try:
            proc.wait(timeout=max(0.0, remaining))
        except subprocess.TimeoutExpired:
            _signal_process_tree(proc, force=True)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
    return signalled


def terminate_process_tree(proc, grace_sec=3.0):
    return terminate_process_trees([proc], grace_sec=grace_sec) > 0


class _StopScope:
    """Generation scope for one unit of work. While active, any
    tracked spawn checks the generation has not moved since the
    scope began; Emergency stop moves it, so the next step of a
    job/recon/install refuses instead of starting."""

    def __init__(self, registry, generation=None):
        self._registry = registry
        self._generation = generation
        self._previous = None

    def __enter__(self):
        if self._generation is None:
            self._generation = self._registry.current_generation()
        self._previous = getattr(self._registry._local, "baseline",
                                 None)
        self._registry._local.baseline = self._generation
        return self._generation

    def __exit__(self, *_exc):
        self._registry._local.baseline = self._previous
        return False


class ProcessRegistry:
    """Thread-safe registry of live companion-owned subprocesses.

    One registry per process (shared singleton below): the GUI's
    installer subprocesses and the companion's exec/tool/browser
    subprocesses all land here in their own process, so one
    emergency_stop() reaches everything that process spawned."""

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = {}   # token -> entry dict
        self._seq = 0
        self._generation = 0
        self._local = threading.local()

    def current_generation(self):
        with self._lock:
            return self._generation

    def scope(self, generation=None):
        return _StopScope(self, generation)

    def baseline(self):
        return getattr(self._local, "baseline", None)

    def check_not_stopped(self):
        base = self.baseline()
        if base is not None and base != self.current_generation():
            raise EmergencyStoppedError(
                "emergency stop: cancelled by owner")

    def check_generation(self, generation):
        """Multi-step guard for callers outside a scope: refuse to
        start the next step when Emergency stop landed since the
        operation began."""
        if generation != self.current_generation():
            raise EmergencyStoppedError(
                "emergency stop: cancelled by owner")

    def register(self, proc, kind="exec", label=""):
        with self._lock:
            self._seq += 1
            token = self._seq
            entry = {"token": token, "process": proc, "kind": kind,
                     "label": label, "startedAt": time.time(),
                     "stopRequested": False}
            self._entries[token] = entry
        return entry

    def unregister(self, entry):
        if not entry:
            return
        with self._lock:
            self._entries.pop(entry.get("token"), None)

    def active(self):
        """Live entries; finished ones are pruned on sight."""
        with self._lock:
            entries = list(self._entries.values())
        live = []
        for entry in entries:
            if entry["process"].poll() is None:
                live.append(entry)
            else:
                self.unregister(entry)
        return live

    def active_count(self):
        return len(self.active())

    def stop_all(self, grace_sec=3.0, on_bump=None):
        """One-shot stop: bump the generation (queued/scoped work
        from before the stop cancels), terminate every live
        registered tree. Creates no latch; the next spawn runs.
        on_bump(generation) runs under the registry lock right
        after the bump, so a queued-count snapshot cannot race a
        worker cancelling that queue. Returns {stopped,
        generation, kinds}."""
        with self._lock:
            self._generation += 1
            generation = self._generation
            # Prune finished entries (e.g. browser profiles that
            # exited on their own) so the registry cannot grow.
            self._entries = {
                token: e for token, e in self._entries.items()
                if e["process"].poll() is None}
            entries = [e for e in self._entries.values()
                       if not e["stopRequested"]]
            for entry in entries:
                entry["stopRequested"] = True
            if on_bump is not None:
                on_bump(generation)
        stopped = terminate_process_trees(
            [e["process"] for e in entries], grace_sec=grace_sec)
        kinds = {}
        for entry in entries:
            kinds[entry["kind"]] = kinds.get(entry["kind"], 0) + 1
        return {"stopped": stopped, "generation": generation,
                "kinds": kinds}


def shared_process_registry():
    """Process-wide registry singleton. Stored on sys so the copy
    of this module running as __main__ (python inspecto_companion.py)
    and the copy wand_install imports share ONE registry - two
    registries would let Emergency stop miss installer processes."""
    registry = getattr(sys, "_inspecto_wand_process_registry", None)
    if registry is None:
        registry = ProcessRegistry()
        sys._inspecto_wand_process_registry = registry
    return registry


def tracked_popen(argv, registry=None, kind="exec", label="",
                  hidden=True, **kwargs):
    """Popen + register. Raises EmergencyStoppedError before
    spawning when this thread's scope predates an emergency stop,
    and self-terminates if the stop landed during the spawn.
    hidden=False for GUI children (browser profiles): the hidden
    STARTUPINFO would hide their main window too."""
    registry = registry or shared_process_registry()
    registry.check_not_stopped()
    kwargs.setdefault("stdin", subprocess.PIPE if kwargs.get("input") is not None else subprocess.DEVNULL)
    if hidden:
        for key, value in hidden_process_kwargs().items():
            kwargs.setdefault(key, value)
    if os.name == "nt":
        kwargs["creationflags"] = kwargs.get("creationflags", 0) | \
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs.setdefault("start_new_session", True)
    generation = registry.current_generation()
    proc = subprocess.Popen(argv, **kwargs)
    entry = registry.register(proc, kind=kind,
                              label=label or str(argv[0]))
    # A stop that landed during the spawn missed this process in
    # its snapshot; the generation move is the proof - terminate
    # ourselves instead of running on past the owner's stop.
    if registry.current_generation() != generation:
        entry["stopRequested"] = True
        terminate_process_tree(proc, grace_sec=1.0)
        registry.unregister(entry)
        raise EmergencyStoppedError(
            "emergency stop: cancelled by owner")
    return proc, entry


def run_tracked(argv, registry=None, kind="exec", label="",
                timeout=120, **kwargs):
    """subprocess.run(capture_output, text) through the registry.
    Timeout kills the whole tree (subprocess.run only kills the
    direct child, orphaning tool grandchildren). Emergency stop
    during the run raises EmergencyStoppedError instead of
    returning a misleading exit code."""
    registry = registry or shared_process_registry()
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.PIPE)
    kwargs.setdefault("text", True)
    kwargs.setdefault("encoding", "utf-8")
    kwargs.setdefault("errors", "replace")
    input_text = kwargs.pop("input", None)
    if input_text is not None:
        kwargs["stdin"] = subprocess.PIPE
    proc, entry = tracked_popen(argv, registry=registry, kind=kind,
                                label=label, **kwargs)
    try:
        # Poll in slices: if Emergency stop killed the tree but an
        # escaped grandchild still holds the output pipe, do not
        # sit in communicate() until the full job timeout.
        deadline = time.time() + max(1, min(int(timeout), 3600))
        while True:
            try:
                out, err = proc.communicate(
                    input=input_text,
                    timeout=max(0.05, min(0.5, deadline - time.time())))
                input_text = None
                break
            except subprocess.TimeoutExpired:
                if entry["stopRequested"] and proc.poll() is not None:
                    raise EmergencyStoppedError(
                        "emergency stop: %s stopped by owner"
                        % (label or argv[0]))
                if time.time() >= deadline:
                    raise
    except subprocess.TimeoutExpired:
        terminate_process_tree(proc, grace_sec=2.0)
        try:
            out, err = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            # A grandchild escaped the tree and holds the pipe;
            # report the timeout with what we have (nothing)
            # instead of hanging the worker forever.
            out, err = "", ""
        raise subprocess.TimeoutExpired(
            argv, timeout, output=out, stderr=err)
    finally:
        registry.unregister(entry)
    if entry["stopRequested"]:
        raise EmergencyStoppedError(
            "emergency stop: %s stopped by owner" % (label or argv[0]))
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)



# --------------------------------------------------------------------------
# Inspecto Wand red-team tooling (Tier 7). Extension probes, Wand executes.
# Tool profiles are their own allowlist: fixed argv templates, rate cap
# baked into argv, structured finding parsers. Scope fence is at its
# loosest setting (Danny 2026-12-13): warn-and-log by default, never
# blocks; empty scope allows everything; a provided scope list only
# adds scopeWarnings for out-of-scope targets. Blocking only with
# explicit scopeMode "strict" (params or config). Rate caps and audit
# logging stay. For Danny's authorized bounty / Tier A work only.
#
# Reverse-engineering profiles (category "re", Danny 2026-12-14):
# target is a local FILE path, argv templates are read-only triage by
# default (no in-place patching/unpacking, no extraction), rate caps
# are nominal (local tools, no network politeness to enforce; jadx
# maps rate to decompiler threads). Tools with no reliable installer
# recipe carry install {} + a note and are detect-only - Wand never
# invents a package id. Note-only entries (heavy GUI/server/plugin)
# run only their version probe; the note says how to actually use
# them. yara needs params.rules (path inside the fence, like the
# ffuf wordlist); capa takes optional params.rules because the pip
# package ships no rule set.
#
# Danny log 2026-12-14 installer fixes: there is NO winget package
# "NationalSecurityAgency.Ghidra" (the id was invented and winget
# rightly reported it not found); radare2/apktool/wabt were
# choco-only, so a machine without choco got no-installer; jadx via
# winget only aliases jadx-gui (the GUI) while the CLI jadx.bat sits
# unlinked inside the WinGet Packages dir; binwalk via pip --user
# lands in Python user Scripts, off PATH; floss via pip tries to
# build binary2strings and dies without MSVC; yara via winget was
# not found in the same session (alias/Packages not on PATH yet).
# Fix: profiles with a "prebuilt" spec install from the OFFICIAL
# GitHub release archive first (wand_install.install_prebuilt),
# package managers stay as fallback, and resolve_tool_candidates()
# searches WinGet Links + WinGet Packages (recursive) + Python
# user/system Scripts + the Wand tools dir, so a binary installed
# seconds ago is found and probed in the same session. A tool only
# counts as installed when that probe actually runs.
# --------------------------------------------------------------------------
def _winget(package_id):
    return ["winget", "install", "--id", package_id, "-e",
            "--accept-source-agreements",
            "--accept-package-agreements"]


def _choco(package):
    return ["choco", "install", package, "-y"]


def _pip(package):
    # python -m pip, not bare pip: pip.exe is often off PATH on
    # Windows while python is on it. --user keeps it out of the
    # system site-packages; refresh_process_path merges the user
    # Scripts dir so the console scripts are found afterwards.
    return ["python", "-m", "pip", "install", "--user",
            "--upgrade", package]


def installer_available(installer, which=None):
    """True when an install recipe can actually run. The pip recipe
    runs through python, so python/python3 on PATH is enough even
    when pip itself is not."""
    which = which or shutil.which
    if installer == "pip":
        return bool(which("pip") or which("python")
                    or which("python3"))
    return bool(which(installer))


# Installer preference order everywhere (GUI + companion).
INSTALLER_ORDER = ("winget", "choco", "pip", "go")


TOOL_PROFILES = {
    "nuclei": {
        "binary": "nuclei", "versionArgv": ["nuclei", "-version"],
        "install": {"winget": ["winget", "install", "--id",
                               "ProjectDiscovery.Nuclei", "-e",
                               "--accept-source-agreements",
                               "--accept-package-agreements"],
                    "go": ["go", "install", "-v",
                           "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"]},
        "rateFlag": "-rl", "rateMax": 50, "rateDefault": 10,
        "timeout": 900,
        "argv": lambda targets, rate: (
            ["nuclei", "-jsonl", "-silent", "-rl", str(rate)] +
            sum([["-u", t] for t in targets], [])),
    },
    "httpx": {
        "binary": "httpx", "versionArgv": ["httpx", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/httpx/cmd/httpx@latest"]},
        "rateFlag": "-rl", "rateMax": 100, "rateDefault": 20,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["httpx", "-json", "-silent", "-rl", str(rate),
             "-title", "-status-code", "-tech-detect"] +
            sum([["-u", t] for t in targets], [])),
    },
    "subfinder": {
        "binary": "subfinder", "versionArgv": ["subfinder", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"]},
        "rateFlag": "-rl", "rateMax": 50, "rateDefault": 10,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["subfinder", "-json", "-silent", "-rl", str(rate)] +
            sum([["-d", t] for t in targets], [])),
    },
    "katana": {
        "binary": "katana", "versionArgv": ["katana", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/katana/cmd/katana@latest"]},
        "rateFlag": "-rl", "rateMax": 50, "rateDefault": 10,
        "timeout": 900,
        "argv": lambda targets, rate: (
            ["katana", "-jsonl", "-silent", "-rl", str(rate),
             "-depth", "2"] +
            sum([["-u", t] for t in targets], [])),
    },
    "dnsx": {
        "binary": "dnsx", "versionArgv": ["dnsx", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"]},
        "rateFlag": "-rl", "rateMax": 100, "rateDefault": 20,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["dnsx", "-json", "-silent", "-rl", str(rate), "-a", "-resp", "-duc"] +
            sum([["-l", t] for t in targets], [])),
    },
    "ffuf": {
        "binary": "ffuf", "versionArgv": ["ffuf", "-V"],
        "install": {"winget": ["winget", "install", "--id", "ffuf.ffuf",
                               "-e", "--accept-source-agreements",
                               "--accept-package-agreements"],
                    "go": ["go", "install",
                           "github.com/ffuf/ffuf/v2@latest"]},
        "rateFlag": "-rate", "rateMax": 100, "rateDefault": 20,
        "timeout": 900,
        # wordlist path is appended by cmd_tools from params.wordlist
        "argv": lambda targets, rate: (
            ["ffuf", "-u", targets[0], "-rate", str(rate),
             "-of", "json", "-s"]),
    },
    "naabu": {
        "binary": "naabu", "versionArgv": ["naabu", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"]},
        "rateFlag": "-rate", "rateMax": 500, "rateDefault": 100,
        "timeout": 900,
        "argv": lambda targets, rate: (
            ["naabu", "-json", "-silent", "-rate", str(rate)] +
            sum([["-host", t] for t in targets], [])),
    },
    "dalfox": {
        "binary": "dalfox", "versionArgv": ["dalfox", "version"],
        "install": {"go": ["go", "install",
                           "github.com/hahwul/dalfox/v2@latest"]},
        "rateFlag": "--delay", "rateMax": 20, "rateDefault": 5,
        "timeout": 900,
        # dalfox rate is a per-request delay in ms: rate r/s -> 1000/r
        "argv": lambda targets, rate: (
            ["dalfox", "url", targets[0], "--format", "jsonl",
             "--no-spinner", "--no-color", "-S", "-w", "1",
             "--skip-mining-all", "--skip-headless", "--skip-bav",
             "--timeout", "10",
             "--delay", str(max(1, int(1000 / max(1, rate))))]),
    },
    "gau": {
        "binary": "gau", "versionArgv": ["gau", "--version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/lc/gau/v2/cmd/gau@latest"]},
        "rateFlag": "--threads", "rateMax": 20, "rateDefault": 5,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["gau", "--threads", str(rate), "--subs"] + list(targets)),
    },
    "waybackurls": {
        "binary": "waybackurls", "versionArgv": ["waybackurls", "-h"],
        "helpProbe": True,
        "install": {"go": ["go", "install", "-v",
                           "github.com/tomnomnom/waybackurls@latest"]},
        "rateFlag": None, "rateMax": 10, "rateDefault": 5,
        "timeout": 600,
        "argv": lambda targets, rate: ["waybackurls"] + list(targets),
    },
    "hakrawler": {
        "binary": "hakrawler", "versionArgv": ["hakrawler", "-h"],
        "helpProbe": True,
        "install": {"go": ["go", "install", "-v",
                           "github.com/hakluke/hakrawler@latest"]},
        "rateFlag": "-t", "rateMax": 20, "rateDefault": 8,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["hakrawler", "-t", str(min(rate, 8)), "-d", "2", "-u",
             "-json", "-timeout", "60"]),
    },
    "tlsx": {
        "binary": "tlsx", "versionArgv": ["tlsx", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/tlsx/cmd/tlsx@latest"]},
        "rateFlag": None, "rateMax": 100, "rateDefault": 20,
        "timeout": 600,
        "argv": lambda targets, rate: (
            ["tlsx", "-json", "-silent", "-duc",
             "-san", "-cn"] +
            sum([["-u", t] for t in targets], [])),
    },
    "cdncheck": {
        "binary": "cdncheck", "versionArgv": ["cdncheck", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"]},
        "rateFlag": None, "rateMax": 50, "rateDefault": 20,
        "timeout": 300,
        "argv": lambda targets, rate: (
            ["cdncheck", "-jsonl", "-silent"] +
            sum([["-i", t] for t in targets], [])),
    },
    "asnmap": {
        "binary": "asnmap", "versionArgv": ["asnmap", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/asnmap/cmd/asnmap@latest"]},
        "rateFlag": None, "rateMax": 20, "rateDefault": 5,
        "timeout": 300,
        "note": "asnmap v1.2+ requires a free PDCP API key "
                "(cloud.projectdiscovery.io); without one it "
                "prompts on the terminal and fails under "
                "no-console (live 2026-12-15). Open Wand Tools, "
                "use Get free key, paste it into the masked PDCP "
                "field and Save & verify. The key is stored in "
                "the user PDCP_API_KEY environment, never logged.",
        "argv": lambda targets, rate: (
            ["asnmap", "-auth=false", "-json", "-silent", "-duc"] +
            sum([["-d", t] for t in targets], [])),
    },
    "interactsh-client": {
        "binary": "interactsh-client",
        "versionArgv": ["interactsh-client", "-version"],
        "install": {"go": ["go", "install", "-v",
                           "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"]},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 120,
        "durationSec": 15,
        "argv": lambda targets, rate: ["interactsh-client", "-json", "-duc", "-auth=false"],
    },
    # -- Reverse engineering (category "re"): target = file path ----
    "ghidra": {
        "binary": "analyzeHeadless", "category": "re",
        "versionArgv": ["analyzeHeadless", "-h"], "helpProbe": True,
        # No winget package exists for Ghidra - official release
        # zip first (support/analyzeHeadless.bat inside), choco
        # fallback. Needs a JDK 25+ on PATH either way.
        "install": {"choco": _choco("ghidra")},
        "prebuilt": {"repo": "NationalSecurityAgency/ghidra",
                     "asset": r"^ghidra_.*_PUBLIC_.*\.zip$",
                     "needsJava": "JDK 25+"},
        "needsJavaMajor": 25,
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 1800,
        "note": "Headless analyzeHeadless from the official "
                "Ghidra release zip; needs a JDK (25+ for "
                "recent Ghidra). Imports + auto-analyzes into a "
                "throwaway project in the fence cwd, deletes it "
                "after; use the exec profile with -postScript for "
                "decompiler export.",
        "argv": lambda targets, rate: (
            ["analyzeHeadless", ".", "wand-ghidra", "-import",
             targets[0], "-overwrite", "-deleteProject"]),
    },
    "rizin": {
        "binary": "rizin", "category": "re",
        "versionArgv": ["rizin", "-v"],
        "install": {"winget": _winget("Rizin.Rizin")},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 600,
        "note": "Auto-analysis + function list (aaa; afl). Cutter "
                "is its GUI; rz-ghidra adds the Ghidra decompiler.",
        "argv": lambda targets, rate: (
            ["rizin", "-q", "-e", "scr.color=false",
             "-c", "aaa; afl", targets[0]]),
    },
    "radare2": {
        "binary": "radare2", "category": "re", "aliases": ["r2"],
        "versionArgv": ["radare2", "-v"],
        "install": {"choco": _choco("radare2")},
        "prebuilt": {"repo": "radareorg/radare2",
                     "assetWindows": r"^radare2-[\d.]+-w64\.zip$",
                     "assetWindowsArm64":
                         r"^radare2-[\d.]+-w64-arm64\.zip$"},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 600,
        "note": "Auto-analysis + function list (aaa; afl). r2ghidra "
                "plugin (r2pm) adds the Ghidra decompiler (pdg).",
        "argv": lambda targets, rate: (
            ["radare2", "-q", "-e", "scr.color=false",
             "-c", "aaa; afl", targets[0]]),
    },
    "jadx": {
        "binary": "jadx", "category": "re",
        "versionArgv": ["jadx", "--version"],
        "install": {"winget": _winget("Skylot.jadx"),
                    "choco": _choco("jadx")},
        # Official CLI zip (bin/jadx.bat + lib jars), NOT the
        # jadx-gui assets: winget only aliases the GUI, and a GUI
        # binary never counts as the CLI being installed.
        "prebuilt": {"repo": "skylot/jadx",
                     "asset": r"^jadx-[\d.]+\.zip$",
                     "needsJava": "JDK 11+"},
        "rateFlag": "-j", "rateMax": 8, "rateDefault": 4,
        "timeout": 900,
        "note": "DEX/APK to Java into ./wand-jadx-out in the fence "
                "cwd (resources skipped); needs a JDK. CLI is "
                "bin/jadx.bat from the official zip (jadx-gui "
                "alone does not count). Rate = decompiler threads.",
        "argv": lambda targets, rate: (
            ["jadx", "-d", "wand-jadx-out", "--no-res",
             "-j", str(rate), targets[0]]),
    },
    "apktool": {
        "binary": "apktool", "category": "re",
        "versionArgv": ["apktool", "--version"],
        "install": {"choco": _choco("apktool")},
        # Official release is a bare jar; Wand installs it with an
        # apktool.bat / apktool wrapper that runs java -jar.
        "prebuilt": {"repo": "iBotPeaches/Apktool",
                     "asset": r"^apktool_[\d.]+\.jar$",
                     "jarWrapper": True, "needsJava": "JDK 8+"},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 900,
        "note": "Decodes APK resources/smali into "
                "./wand-apktool-out in the fence cwd; needs a JDK. "
                "Rebuild/sign via the exec profile on a copy.",
        "argv": lambda targets, rate: (
            ["apktool", "d", "-f", "-o", "wand-apktool-out",
             targets[0]]),
    },
    "frida-tools": {
        "binary": "frida-ps", "category": "re",
        "versionArgv": ["frida-ps", "--version"],
        "install": {"pip": _pip("frida-tools")},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 120,
        "note": "Lists local processes (frida-ps -a); target file "
                "is ignored. Device work (frida-ps -U, frida-trace) "
                "goes through the exec profile; frida-server on "
                "the device must match this version.",
        "argv": lambda targets, rate: ["frida-ps", "-a"],
    },
    "objection": {
        "binary": "objection", "category": "re",
        "versionArgv": ["objection", "version"],
        "install": {"pip": _pip("objection")},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 120,
        "note": "Runtime mobile exploration on Frida; needs a "
                "device + app (objection -g <app> explore), so the "
                "template only proves the install. Run explore "
                "sessions through the exec profile.",
        "argv": lambda targets, rate: ["objection", "version"],
    },
    "binwalk": {
        "binary": "binwalk", "category": "re",
        "versionArgv": ["binwalk", "--version"],
        # PyPI "binwalk" 2.1.0 is an incomplete 2015 upload:
        # import dies with No module named 'binwalk.core' and pip
        # then loops on "Requirement already satisfied" (Danny log
        # 2026-12-15). The maintained route is binwalk3 (Rust v3,
        # bundled Windows x64 exe): uninstall both names first,
        # force-reinstall, then copy the bundled exe into the Wand
        # tools dir as binwalk.exe (wand_install does this).
        "pythonScript": True,
        "pipReplace": {"remove": ["binwalk", "binwalk3"],
                       "package": "binwalk3",
                       "bundledExe": "binwalk_bin/"
                                     "binwalk_windows_x64.exe"},
        "install": {"pip": ["python", "-m", "pip", "install",
                            "--user", "--upgrade",
                            "--force-reinstall", "--no-cache-dir",
                            "binwalk3"]},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 900,
        "note": "Signature scan only (no extraction). Extract "
                "with binwalk -e on a copy via the exec profile. "
                "Installed via binwalk3 (PyPI binwalk 2.1.0 is "
                "broken); Wand copies its bundled Windows exe "
                "into the Wand tools dir as binwalk.exe.",
        "argv": lambda targets, rate: ["binwalk", targets[0]],
    },
    "floss": {
        "binary": "floss", "category": "re",
        "versionArgv": ["floss", "--version"],
        "install": {"pip": _pip("flare-floss")},
        # Official standalone zip first: pip flare-floss builds
        # binary2strings from source and dies without MSVC.
        "prebuilt": {"repo": "mandiant/flare-floss",
                     "assetWindows": r"^floss-.*-windows\.zip$",
                     "assetLinux": r"^floss-.*-linux\.zip$",
                     "assetDarwin": r"^floss-.*-macos\.zip$"},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 900,
        "note": "FLARE obfuscated-string solver (stack/tight/"
                "decoded strings). Official standalone zip; the "
                "pip route (flare-floss) needs MSVC to build "
                "binary2strings, so it is only a fallback.",
        "argv": lambda targets, rate: ["floss", targets[0]],
    },
    "capa": {
        "binary": "capa", "category": "re",
        "versionArgv": ["capa", "--version"],
        "install": {"pip": _pip("flare-capa")},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 900,
        "note": "Capability detection, JSON out. The pip package "
                "ships NO rules: pass params.rules (capa-rules "
                "dir inside the fence) or use the standalone "
                "capa binary which embeds them.",
        "argv": lambda targets, rate: ["capa", "-j", targets[0]],
    },
    "yara": {
        "binary": "yara", "category": "re",
        "aliases": ["yara64", "yara32"],
        "versionArgv": ["yara", "--version"],
        "install": {"winget": _winget("VirusTotal.YARA")},
        # Official win64 zip ships yara64.exe; resolution also
        # searches WinGet Links/Packages so a winget install is
        # found in the same session, alias or not.
        "prebuilt": {"repo": "VirusTotal/yara",
                     "assetWindows": r"^yara-.*-win64\.zip$",
                     "assetWindowsArm64": r"^yara-.*-win64\.zip$"},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 600,
        "note": "Needs params.rules (rules file/dir inside the "
                "fence); template scans the target file with "
                "those rules. yara-python is a library, not this "
                "CLI, so no pip recipe.",
        "argv": lambda targets, rate: ["yara", "-w", targets[0]],
    },
    "wabt": {
        "binary": "wasm2wat", "category": "re",
        "versionArgv": ["wasm2wat", "--version"],
        "install": {"choco": _choco("wabt")},
        "prebuilt": {"repo": "WebAssembly/wabt",
                     "assetWindows":
                         r"^wabt-[\d.]+-windows-x64\.tar\.gz$",
                     "assetLinux":
                         r"^wabt-[\d.]+-linux-x64\.tar\.gz$",
                     "assetDarwin":
                         r"^wabt-[\d.]+-macos-arm64\.tar\.gz$"},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 300,
        "note": "wasm2wat disassembly to stdout (all features "
                "enabled). Sibling tools: wasm-objdump, "
                "wasm-decompile, wat2wasm.",
        "argv": lambda targets, rate: (
            ["wasm2wat", "--enable-all", targets[0]]),
    },
    "upx": {
        "binary": "upx", "category": "re",
        "versionArgv": ["upx", "--version"],
        "install": {"winget": _winget("UPX.UPX")},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 300,
        "note": "Template packs a COPY to ./wand-upx-packed.exe "
                "in the fence cwd (upx -t on an unpacked file "
                "always fails NotPackedException, live "
                "2026-12-15); original untouched. Test/unpack "
                "via the exec profile.",
        "argv": lambda targets, rate: (
            ["upx", "-f", "-o", "wand-upx-packed.exe",
             targets[0]]),
    },
    "detect-it-easy": {
        "binary": "diec", "category": "re",
        "versionArgv": ["diec", "--help"], "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 5, "rateDefault": 1,
        "timeout": 300,
        "note": "Detect-only: no reliable current installer "
                "(choco 'die' is stale). Get diec from the "
                "horsicq/Detect-It-Easy releases and put it on "
                "PATH; template identifies compiler/packer.",
        "argv": lambda targets, rate: ["diec", targets[0]],
    },
    "r2ghidra": {
        "binary": "r2ghidra", "category": "re", "noteOnly": True,
        "versionArgv": ["r2ghidra", "--version"], "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only plugin, not a standalone tool: "
                "r2pm -ci r2ghidra inside radare2 (pdg), or "
                "rz-ghidra for rizin/Cutter.",
        "argv": lambda targets, rate: ["r2ghidra", "--version"],
    },
    "mobsf": {
        "binary": "mobsf", "category": "re", "noteOnly": True,
        "versionArgv": ["mobsf", "--version"], "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only, heavy server: run the official "
                "Docker image "
                "(opensecurity/mobile-security-framework-mobsf) "
                "in the lab and drive its REST API; Wand does "
                "not install it.",
        "argv": lambda targets, rate: ["mobsf", "--version"],
    },
    "binary-ninja": {
        "binary": "binaryninja", "category": "re",
        "noteOnly": True,
        "versionArgv": ["binaryninja", "--version"],
        "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only: commercial (free edition exists), "
                "GUI + Python API. Install from binary.ninja; "
                "headless work goes through its API, not a CLI "
                "template.",
        "argv": lambda targets, rate: ["binaryninja", "--version"],
    },
    "ghidramcp": {
        "binary": "ghidra-mcp", "category": "re", "noteOnly": True,
        "versionArgv": ["ghidra-mcp", "--version"],
        "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only plugin: GhidraMCP installs inside "
                "Ghidra plus an MCP bridge process; there is no "
                "standalone binary to detect reliably. Rising "
                "agent-RE route once Ghidra itself is in.",
        "argv": lambda targets, rate: ["ghidra-mcp", "--version"],
    },
    "cutter": {
        "binary": "cutter", "category": "re", "noteOnly": True,
        "versionArgv": ["cutter", "--version"], "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only GUI front end for rizin (with "
                "rz-ghidra decompiler). Wand drives rizin "
                "headless; open Cutter by hand for graph view.",
        "argv": lambda targets, rate: ["cutter", "--version"],
    },
    "imhex": {
        "binary": "imhex", "category": "re", "noteOnly": True,
        "versionArgv": ["imhex", "--version"], "helpProbe": True,
        "install": {},
        "rateFlag": None, "rateMax": 1, "rateDefault": 1,
        "timeout": 60,
        "note": "Note-only GUI hex editor (pattern language "
                "for structured formats). Interactive tool; "
                "Wand detects it, Danny opens it.",
        "argv": lambda targets, rate: ["imhex", "--version"],
    },
}



def probe_ok(profile, rc, output):
    """Version probe verdict. Most tools exit 0 on -version. Tools with
    no version flag (hakrawler, waybackurls) are probed with -h; Go's
    flag package prints usage and exits 2 for -h, so exit 2 plus
    usage-like output proves the binary runs. Exit 2 without usage
    text (real flag error / broken binary) still fails."""
    if rc == 0:
        return True
    # Help probes: Go flag tools exit 2 on -h; analyzeHeadless/diec
    # style launchers exit 1 after printing usage. Either proves
    # the binary runs, but only with usage-like output.
    if rc in (1, 2) and profile.get("helpProbe"):
        text = str(output or "").lower()
        if "usage" in text or "flag" in text or "-h" in text:
            return True
        # Long help output may reach us tail-truncated (installer
        # runner keeps only the last chars), losing the "Usage of"
        # header. Flag-definition lines in the tail still prove the
        # binary ran and printed its help.
        return bool(re.search(r"(?m)^\s{1,4}-[a-z][\w-]*\b", text))
    return False

# --------------------------------------------------------------------------
# PATH refresh (Windows installer disease, fixed 3.8.5)
# winget/choco/go installers update the REGISTRY PATH, not the PATH of
# already-running processes. A Wand started before Go existed therefore
# kept reporting "go not on PATH" forever, and `go install` binaries land
# in ~/go/bin which is on nobody's PATH by default. refresh_process_path
# re-reads the registry (winreg, Windows only), merges GOPATH/bin,
# GOBIN, ~/go/bin and the default Go install dir into this process's
# PATH, and is called before/after every tool detect + install so a
# fresh install is visible in the same session - no reopen needed.
# --------------------------------------------------------------------------
def registry_path_entries(winreg_module=None):
    """PATH entries from the Windows registry (machine + user).
    Returns [] on non-Windows or any registry error. The module is
    injectable so tests can mock winreg on any OS."""
    if winreg_module is None:
        if not sys.platform.startswith("win"):
            return []
        try:
            import winreg as winreg_module
        except ImportError:
            return []
    entries = []
    locations = (
        (winreg_module.HKEY_LOCAL_MACHINE,
         r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        (winreg_module.HKEY_CURRENT_USER, r"Environment"),
    )
    for hive, subkey in locations:
        try:
            with winreg_module.OpenKey(hive, subkey) as key:
                value, _kind = winreg_module.QueryValueEx(key, "Path")
        except OSError:
            continue
        for entry in str(value or "").split(";"):
            entry = os.path.expandvars(entry.strip())
            if entry:
                entries.append(entry)
    return entries


def go_bin_dirs(env=None, home=None):
    """Directories `go install` drops binaries into: GOBIN, each
    GOPATH entry's bin/, and the default ~/go/bin."""
    env = os.environ if env is None else env
    home = home or env.get("USERPROFILE") or env.get("HOME") \
        or os.path.expanduser("~")
    dirs = []
    if env.get("GOBIN"):
        dirs.append(env["GOBIN"])
    for entry in str(env.get("GOPATH") or "").split(os.pathsep):
        if entry.strip():
            dirs.append(os.path.join(entry.strip(), "bin"))
    dirs.append(os.path.join(home, "go", "bin"))
    seen, out = set(), []
    for d in dirs:
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def known_go_dirs(env=None):
    """Default Go install locations a registry refresh might still
    miss (installer wrote PATH for a different user, etc.)."""
    env = os.environ if env is None else env
    dirs = []
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            dirs.append(os.path.join(env[var], "Go", "bin"))
    if env.get("LOCALAPPDATA"):
        dirs.append(os.path.join(env["LOCALAPPDATA"], "Programs",
                                 "Go", "bin"))
    return dirs


def _home_of(env, home):
    return home or env.get("USERPROFILE") or env.get("HOME") \
        or os.path.expanduser("~")


def _dedupe(dirs):
    seen, out = set(), []
    for d in dirs:
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def wand_tools_dir(env=None, home=None):
    """Where official prebuilt archives are extracted:
    ~/.inspecto-wand/tools/<tool>/ (whole archive, siblings kept)."""
    env = os.environ if env is None else env
    return os.path.join(_home_of(env, home), ".inspecto-wand",
                        "tools")


def winget_link_dirs(env=None, home=None):
    """WinGet Links dirs (user + machine scope): portable-package
    aliases live here, but the dir is often missing from the PATH
    of an already-running process (yara, 2026-12-14)."""
    env = os.environ if env is None else env
    home = _home_of(env, home)
    dirs = []
    if env.get("LOCALAPPDATA"):
        dirs.append(os.path.join(env["LOCALAPPDATA"], "Microsoft",
                                 "WinGet", "Links"))
    appdata_local = os.path.join(home, "AppData", "Local")
    if os.path.isdir(appdata_local):
        dirs.append(os.path.join(appdata_local, "Microsoft",
                                 "WinGet", "Links"))
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            dirs.append(os.path.join(env[var], "WinGet", "Links"))
    return _dedupe(dirs)


def winget_package_dirs(env=None, home=None):
    """WinGet Packages roots (user + machine scope). The real
    binaries live in per-package subdirs here, sometimes without
    any Links alias (jadx CLI) - searched recursively, never
    dumped wholesale onto PATH."""
    env = os.environ if env is None else env
    home = _home_of(env, home)
    dirs = []
    if env.get("LOCALAPPDATA"):
        dirs.append(os.path.join(env["LOCALAPPDATA"], "Microsoft",
                                 "WinGet", "Packages"))
    appdata_local = os.path.join(home, "AppData", "Local")
    if os.path.isdir(appdata_local):
        dirs.append(os.path.join(appdata_local, "Microsoft",
                                 "WinGet", "Packages"))
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            dirs.append(os.path.join(env[var], "WinGet", "Packages"))
    return _dedupe(dirs)


def python_scripts_dirs(env=None, home=None):
    """Python Scripts dirs, user and system: pip --user console
    scripts land in %APPDATA%\\Python\\Python3xx\\Scripts (binwalk,
    2026-12-14), per-user installs in
    %LOCALAPPDATA%\\Programs\\Python\\Python3xx\\Scripts, system
    installs in %ProgramFiles%\\Python3xx\\Scripts. None of them
    is reliably on PATH."""
    env = os.environ if env is None else env
    home = _home_of(env, home)
    patterns = []
    if env.get("APPDATA"):
        patterns.append(os.path.join(env["APPDATA"], "Python",
                                     "Python*", "Scripts"))
    roaming = os.path.join(home, "AppData", "Roaming")
    if os.path.isdir(roaming):
        patterns.append(os.path.join(roaming, "Python", "Python*",
                                     "Scripts"))
    if env.get("LOCALAPPDATA"):
        patterns.append(os.path.join(env["LOCALAPPDATA"], "Programs",
                                     "Python", "Python*", "Scripts"))
        patterns.append(os.path.join(env["LOCALAPPDATA"], "Python",
                                     "Python*", "Scripts"))
    local = os.path.join(home, "AppData", "Local")
    if os.path.isdir(local):
        patterns.append(os.path.join(local, "Programs", "Python",
                                     "Python*", "Scripts"))
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            patterns.append(os.path.join(env[var], "Python*",
                                         "Scripts"))
    dirs = []
    for pattern in patterns:
        dirs += sorted(globmod.glob(pattern))
    return _dedupe(dirs)


def known_tool_dirs(env=None, home=None):
    """Flat dirs installers drop console scripts/shims into, none
    reliably on PATH: WinGet Links, Python user/system Scripts,
    the Wand prebuilt tools subdirs, and ~/.local/bin. Merged by
    refresh_process_path so a tool installed seconds ago is found
    in the same session. WinGet Packages is recursive-only (see
    resolve_tool_candidates), not a PATH entry."""
    env = os.environ if env is None else env
    home = _home_of(env, home)
    dirs = [os.path.join(home, ".local", "bin")]
    dirs += winget_link_dirs(env, home=home)
    dirs += python_scripts_dirs(env, home=home)
    tools = wand_tools_dir(env, home=home)
    for pattern in ("*", os.path.join("*", "bin"),
                    os.path.join("*", "support"),
                    os.path.join("*", "*", "bin"),
                    os.path.join("*", "*", "support")):
        dirs += sorted(d for d in globmod.glob(
            os.path.join(tools, pattern)) if os.path.isdir(d))
    return _dedupe(dirs)


def profile_installers(profile):
    """Installer route names for display: package-manager recipes
    plus "prebuilt" when the profile has an official-release spec."""
    routes = sorted(profile.get("install") or {})
    if profile.get("prebuilt"):
        routes.append("prebuilt")
    return routes


def tool_binary_names(profile):
    """Binary names that count as this tool: the primary plus CLI
    aliases (yara64 for yara, r2 for radare2). GUI names are never
    aliases - jadx-gui does not make the jadx CLI installed."""
    return [profile["binary"]] + list(profile.get("aliases") or [])


def _candidate_filenames(name, windows_style):
    if windows_style:
        return [name + ".exe", name + ".bat", name + ".cmd", name]
    return [name, name + ".exe", name + ".bat", name + ".cmd"]


def _is_windows_style(env, system):
    if system:
        return str(system).lower().startswith("win")
    if os.name == "nt":
        return True
    return bool(env.get("LOCALAPPDATA") or env.get("APPDATA"))


def resolve_tool_candidates(name, which=None, env=None, home=None,
                            system=None, include_recursive=False):
    """Ordered candidate paths for a tool, best first.

    Order: go/bin (a same-name Python CLI on PATH must not shadow
    the ProjectDiscovery tool), then PATH via `which` (primary,
    then aliases), then flat known dirs (WinGet Links, Python
    Scripts, Wand tools subdirs, ~/.local/bin), then a bounded
    recursive search of WinGet Packages + the Wand tools dir
    (jadx.bat / analyzeHeadless.bat / yara64.exe live there with
    no PATH entry). Callers probe candidates in order and only
    call the tool installed when a probe actually runs - a file
    merely existing is never enough."""
    profile = TOOL_PROFILES[name] if isinstance(name, str) else name
    env = os.environ if env is None else env
    home = _home_of(env, home)
    which = which or shutil.which
    windows_style = _is_windows_style(env, system)
    names = tool_binary_names(profile)
    candidates = []

    def add(path):
        if path and os.path.normcase(path) not in \
                [os.path.normcase(c) for c in candidates]:
            candidates.append(path)

    for d in go_bin_dirs(env, home=home):
        for binary in names:
            for filename in _candidate_filenames(binary,
                                                 windows_style):
                cand = os.path.join(d, filename)
                if os.path.isfile(cand):
                    add(cand)
    for binary in names:
        try:
            add(which(binary))
        except Exception:
            pass
    flat_dirs = known_tool_dirs(env, home=home)
    for binary in names:
        for d in flat_dirs:
            for filename in _candidate_filenames(binary,
                                                 windows_style):
                cand = os.path.join(d, filename)
                if os.path.isfile(cand):
                    add(cand)
    if candidates and not include_recursive:
        return candidates
    # Recursive last resort: WinGet Packages + Wand prebuilt tools.
    # include_recursive forces the walk even when a flat candidate
    # exists, so probe loops can fall through a broken Links shim
    # to the real binary inside Packages.
    wanted = {}
    for rank, binary in enumerate(names):
        for ext_rank, filename in enumerate(
                _candidate_filenames(binary, windows_style)):
            wanted.setdefault(filename.lower(), (rank, ext_rank))
    found = []
    roots = winget_package_dirs(env, home=home) \
        + [wand_tools_dir(env, home=home)]
    for root in roots:
        for filename, depth, path in _walk_tool_root(root):
            rank = wanted.get(filename.lower())
            if rank is not None:
                found.append((rank[0], rank[1], depth, path))
    for _rank, _ext, _depth, path in sorted(found):
        add(path)
    return candidates


# Recursive-root walk cache: probing 28 GUI tools must not walk
# WinGet Packages 28 times. Keyed by root mtime (a winget/prebuilt
# install creates a new package/tool dir, bumping it) + 60s TTL.
_WALK_CACHE = {}


def _walk_tool_root(root):
    """[(filename, depth, path)] under root, depth <= 6, cached."""
    if not os.path.isdir(root):
        return []
    try:
        mtime = os.stat(root).st_mtime_ns
    except OSError:
        return []
    cached = _WALK_CACHE.get(root)
    if cached and cached[0] == mtime \
            and time.time() - cached[1] < 60:
        return cached[2]
    entries = []
    root_depth = root.rstrip("\\/").count(os.sep)
    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip("\\/").count(os.sep) - root_depth
        if depth >= 6:
            dirnames[:] = []
        for filename in filenames:
            entries.append((filename, depth,
                            os.path.join(dirpath, filename)))
    _WALK_CACHE[root] = (mtime, time.time(), entries)
    return entries


def resolve_tool_path(name, which=None, env=None, home=None,
                      system=None):
    """Best candidate path for a tool, or None. See
    resolve_tool_candidates for the search order."""
    candidates = resolve_tool_candidates(
        name, which=which, env=env, home=home, system=system)
    return candidates[0] if candidates else None


def executable_argv(argv, system=None):
    """Argv that actually starts argv[0] on Windows: CreateProcess
    cannot run .bat/.cmd files directly (jadx.bat,
    analyzeHeadless.bat, apktool.bat), they need cmd.exe /c.
    Everything else passes through unchanged."""
    argv = list(argv)
    windows = str(system).lower().startswith("win") if system \
        else os.name == "nt"
    if windows and argv and str(argv[0]).lower().endswith(
            (".bat", ".cmd")):
        return ["cmd.exe", "/c"] + argv
    return argv


def parse_java_major(text):
    """Major version from `java -version` output, or None.
    'openjdk version "21.0.5"' -> 21; legacy '1.8.0_401' -> 8."""
    match = re.search(r'version\s+"?(\d+)(?:\.(\d+))?',
                      str(text or ""))
    if not match:
        match = re.search(r"\b(?:openjdk|java)\s+(\d+)(?:\.(\d+))?",
                          str(text or ""), re.I)
    if not match:
        return None
    major, minor = int(match.group(1)), match.group(2)
    if major == 1 and minor is not None:
        return int(minor)
    return major


def _java_dir_major(path):
    match = re.search(r"(?:jdk|jre)[-_ ]?(\d+)", os.path.basename(
        str(path or "")), re.I)
    if match:
        return int(match.group(1))
    match = re.match(r"(\d+)(?:\.\d+)*$", os.path.basename(
        str(path or "")))
    return int(match.group(1)) if match else None


def java_home_candidates(env=None, home=None):
    """Installed JDK/JRE homes: JAVA_HOME, Adoptium/Microsoft/
    Oracle/Azul install dirs, and Wand's own prebuilt JDK."""
    env = os.environ if env is None else env
    home = _home_of(env, home)
    dirs = []
    if env.get("JAVA_HOME"):
        dirs.append(env["JAVA_HOME"])
    patterns = []
    for var in ("ProgramFiles", "ProgramFiles(x86)"):
        if env.get(var):
            for vendor in ("Eclipse Adoptium", "Microsoft", "Java",
                           "Azul", "Amazon Corretto"):
                patterns.append(os.path.join(
                    env[var], vendor, "*"))
    if env.get("LOCALAPPDATA"):
        patterns.append(os.path.join(
            env["LOCALAPPDATA"], "Programs", "Eclipse Adoptium",
            "*"))
    tools = wand_tools_dir(env, home=home)
    patterns += [os.path.join(tools, "jdk*"),
                 os.path.join(tools, "jdk-*", "*")]
    for pattern in patterns:
        dirs += sorted(d for d in globmod.glob(pattern)
                       if os.path.isdir(d))
    return _dedupe(dirs)


def find_java_home(min_major=21, env=None, home=None):
    """Best installed JDK home at/above min_major (by dir name),
    or None. JAVA_HOME with an unversioned name is trusted only
    when nothing versioned qualifies - the probe still decides."""
    best, fallback = None, None
    for cand in java_home_candidates(env, home=home):
        java = os.path.join(cand, "bin", "java.exe")
        if not os.path.isfile(java):
            java = os.path.join(cand, "bin", "java")
        if not os.path.isfile(java):
            continue
        major = _java_dir_major(cand)
        if major is None:
            fallback = fallback or cand
        elif major >= min_major and (best is None
                                     or major > best[0]):
            best = (major, cand)
    if best:
        return best[1]
    env = os.environ if env is None else env
    if fallback and env.get("JAVA_HOME") == fallback:
        return fallback
    return None


def tool_probe_argv(profile, candidate, which=None):
    """Argv to probe a resolved candidate. Extensionless Python
    scripts (binwalk in Scripts, no .exe) run via the interpreter
    - CreateProcess cannot start them on Windows (probe exit
    None in Danny's 2026-12-14 log)."""
    args = list(profile["versionArgv"][1:])
    return _script_wrapped(profile, candidate, which) + args


def tool_run_argv(profile, argv, which=None):
    """Run argv with argv[0] script-wrapped when needed."""
    if not argv:
        return list(argv)
    return _script_wrapped(profile, argv[0], which) + list(argv[1:])


def _script_wrapped(profile, candidate, which=None):
    base = os.path.basename(str(candidate or ""))
    if profile.get("pythonScript") and "." not in base:
        which = which or shutil.which
        python = which("python") or which("python3") \
            or sys.executable
        return [python, candidate]
    return [candidate]


def merge_path_entries(current, extra, sep=None):
    """current PATH string + extra entries, deduped. Windows entries
    compare case-insensitively and ignore a trailing slash."""
    sep = os.pathsep if sep is None else sep
    windows_style = sep == ";"

    def key(entry):
        norm = entry.strip().rstrip("\\/")
        return norm.lower() if windows_style else norm

    merged, seen = [], set()
    for entry in list(str(current or "").split(sep)) + list(extra or []):
        entry = str(entry or "").strip()
        if not entry or key(entry) in seen:
            continue
        seen.add(key(entry))
        merged.append(entry)
    return sep.join(merged)


PDCP_API_KEY_URL = "https://cloud.projectdiscovery.io/settings/api-key"


def pdcp_config_paths(env=None, home=None):
    env = os.environ if env is None else env
    home = home or env.get("USERPROFILE") or os.path.expanduser("~")
    paths = [os.path.join(home, ".config", "projectdiscovery",
                          "pdcp.yaml")]
    appdata = env.get("APPDATA")
    if appdata:
        paths.append(os.path.join(appdata, "projectdiscovery",
                                  "pdcp.yaml"))
    return paths


def _pdcp_key_from_yaml(path):
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                match = re.match(r"\s*api-key\s*:\s*(.+?)\s*$", line)
                if match:
                    return match.group(1).strip(" \t\"'")
    except OSError:
        pass
    return ""


def pdcp_api_key(env=None, registry_reader=None, home=None):
    """Current PDCP key from process env, Windows user registry,
    or ProjectDiscovery's pdcp.yaml. Value is for subprocess env
    only: callers must never log or return it."""
    env = os.environ if env is None else env
    value = str(env.get("PDCP_API_KEY") or "").strip()
    if value:
        return value
    if registry_reader is None and os.name == "nt":
        def registry_reader():
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                "Environment") as key:
                return winreg.QueryValueEx(key, "PDCP_API_KEY")[0]
    if registry_reader is not None:
        try:
            value = str(registry_reader() or "").strip()
            if value:
                return value
        except Exception:
            pass
    for path in pdcp_config_paths(env=env, home=home):
        value = _pdcp_key_from_yaml(path)
        if value:
            return value
    return ""


def pdcp_key_status(env=None, registry_reader=None, home=None):
    configured = bool(pdcp_api_key(env=env,
                                   registry_reader=registry_reader,
                                   home=home))
    return {"pdcpConfigured": configured,
            "pdcpKeyUrl": PDCP_API_KEY_URL,
            "pdcpOnboarding": (
                "PDCP key configured" if configured else
                "asnmap needs a free PDCP API key: open Wand "
                "Tools, press Get free key, paste the key into "
                "the masked field, then Save & verify.")}


def refresh_pdcp_api_key(env=None, registry_reader=None, home=None):
    """Pull a key saved after companion startup into this process
    env so asnmap inherits it without a companion restart."""
    env = os.environ if env is None else env
    value = pdcp_api_key(env={}, registry_reader=registry_reader,
                         home=home) or pdcp_api_key(
                             env=env, registry_reader=lambda: "",
                             home=home)
    if value:
        env["PDCP_API_KEY"] = value
    return bool(value)


def refresh_process_path(env=None, registry_reader=None, sep=None,
                         home=None):
    """Merge registry PATH + go bin dirs + WinGet Links + Python
    user/system Scripts + Wand tools subdirs into env["PATH"] in
    place. Returns the new PATH string. Safe on non-Windows:
    registry read is a no-op there, the dirs still merge. WinGet
    Packages is searched recursively by resolve_tool_candidates,
    not flattened onto PATH."""
    env = os.environ if env is None else env
    reader = registry_reader or registry_path_entries
    try:
        extra = list(reader() or [])
    except Exception:
        extra = []
    extra += go_bin_dirs(env, home=home) + known_go_dirs(env) \
        + known_tool_dirs(env, home=home)
    env["PATH"] = merge_path_entries(env.get("PATH", ""), extra, sep=sep)
    # A JDK 25+ on disk beats an older java earlier on PATH
    # (jadx's JRE 11 shadowed Ghidra, 2026-12-14): pin JAVA_HOME
    # and put its bin first so analyzeHeadless finds it.
    jdk = find_java_home(25, env=env, home=home)
    if jdk:
        env["JAVA_HOME"] = jdk
        sep = os.pathsep if sep is None else sep
        env["PATH"] = merge_path_entries(
            os.path.join(jdk, "bin"),
            env["PATH"].split(sep), sep=sep)
    return env["PATH"]


# Go bootstrap recipes, tried in order when a tool only has a
# `go install` recipe and Go is missing.
GO_BOOTSTRAP_RECIPES = (
    ("winget", ["winget", "install", "--id", "GoLang.Go", "-e",
                "--accept-source-agreements",
                "--accept-package-agreements"]),
    ("choco", ["choco", "install", "golang", "-y"]),
)


def target_host(target):
    t = str(target).strip()
    if "://" in t:
        from urllib.parse import urlparse
        return (urlparse(t).hostname or "").lower()
    return t.split("/")[0].split(":")[0].lower()


def scope_allows(scope, target):
    if not scope:
        return True
    host = target_host(target)
    if not host:
        return False
    for entry in scope:
        e = str(entry).strip().lower()
        if "://" in e:
            from urllib.parse import urlparse
            e = urlparse(e).hostname or e
        e = e.lstrip("*.").split("/")[0].split(":")[0]
        if host == e or host.endswith("." + e):
            return True
    return False


def _scope_rule_matches(rule, host, path):
    """One imported scope rule (see PROTOCOL.md scope config)."""
    if not rule or not host:
        return False
    kind = rule.get("kind")
    if kind == "exact":
        return host == rule.get("host")
    if kind == "url":
        prefix = rule.get("pathPrefix")
        return host == rule.get("host") and (
            not prefix or str(path or "/").startswith(prefix))
    if kind == "wildcard":
        base = rule.get("host") or ""
        return host != base and host.endswith("." + base)
    if kind in ("ip", "cidr"):
        import ipaddress
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        try:
            if kind == "ip":
                return addr == ipaddress.ip_address(rule.get("ip"))
            return addr in ipaddress.ip_network(
                rule.get("cidr"), strict=False)
        except ValueError:
            return False
    return False


def _parent_domain(host):
    labels = str(host).split(".")
    return ".".join(labels[1:]) if len(labels) > 2 else host


def match_scope_config(config, target):
    """Match a target against an imported scope config (the shape
    Inspecto scope_import produces). Distance is the warn gradient:
    0 exact/url/ip/cidr, 1 wildcard subdomain, 2 near (parent,
    sibling or apex of a rule host), 3 unrelated. Exclusions win.
    Warn-and-log by default; strict mode is the caller's decision."""
    from urllib.parse import urlparse
    text = str(target or "")
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
    else:
        host = text.lower().lstrip("*.").split("/")[0].split(":")[0]
        path = "/"
    config = config or {}
    for rule in config.get("exclusions") or []:
        if _scope_rule_matches(rule, host, path):
            return {"target": text, "host": host, "inScope": False,
                    "excluded": True, "distance": 0,
                    "matchedRule": rule,
                    "warning": "target matches an out-of-scope "
                               "exclusion: " + text}
    best = None
    for rule in config.get("rules") or []:
        if not _scope_rule_matches(rule, host, path):
            continue
        distance = 1 if rule.get("kind") == "wildcard" else 0
        if best is None or distance < best["distance"]:
            best = {"target": text, "host": host, "inScope": True,
                    "excluded": False, "distance": distance,
                    "matchedRule": rule, "warning": None}
    if best:
        return best
    near = any(
        rule.get("host") and (
            host == rule["host"]
            or _parent_domain(host) == _parent_domain(rule["host"])
            or host.endswith("." + rule["host"])
            or rule["host"].endswith("." + host))
        for rule in config.get("rules") or [])
    distance = 2 if near else 3
    return {"target": text, "host": host, "inScope": False,
            "excluded": False, "distance": distance,
            "matchedRule": None,
            "warning": "scope warning: target " + (
                "near scope (distance 2, parent/sibling of a rule host)"
                if distance == 2 else
                "outside imported scope (distance 3)") +
                ": " + text +
                " (permissive mode, running anyway; set scopeMode "
                "strict to block)"}


def scope_distance(target, scope=None, scope_config=None):
    """Distance of a target from the declared scope, 0..3.

    0 exact/in-scope, 1 wildcard subdomain, 2 near (parent/sibling/
    apex of a scope host), 3 unrelated or excluded. With no scope
    declared at all everything is distance 0 (warn-and-log house
    rule: empty scope allows everything). Used by recursive recon to
    price and prune graph expansion; never blocks by itself."""
    if scope_config and isinstance(scope_config.get("rules"), list):
        match = match_scope_config(scope_config, target)
        return 3 if match["excluded"] else match["distance"]
    if not scope:
        return 0
    if scope_allows(scope, target):
        host = target_host(target)
        for entry in scope:
            e = str(entry).strip().lower().lstrip("*.")
            e = e.split("/")[0].split(":")[0]
            if "://" in e:
                from urllib.parse import urlparse
                e = urlparse(e).hostname or e
            if host == e:
                return 0
        return 1
    host = target_host(target)
    for entry in scope:
        e = str(entry).strip().lower().lstrip("*.")
        e = e.split("/")[0].split(":")[0]
        if "://" in e:
            from urllib.parse import urlparse
            e = urlparse(e).hostname or e
        if e and (host == e or _parent_domain(host) == _parent_domain(e)
                  or host.endswith("." + e) or e.endswith("." + host)):
            return 2
    return 3


NUCLEI_SEVERITIES = ("info", "low", "medium", "high", "critical",
                     "unknown")
# A tag / template-id token: starts alphanumeric, then word chars,
# dot or hyphen. No slash, comma, space, leading dash or shell
# metacharacters - a token can never become another flag or a path.
_NUCLEI_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _nuclei_tokens(value, field, limit):
    if value is None:
        return []
    if isinstance(value, str):
        raw = value.split(",")
    elif isinstance(value, (list, tuple)):
        raw = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError(
                    "params.%s entries must be strings" % field)
            raw.extend(item.split(","))
    else:
        raise ValueError(
            "params.%s must be a string or list of strings" % field)
    tokens = []
    for token in raw:
        token = token.strip()
        if not token:
            continue
        if not _NUCLEI_TOKEN.match(token):
            raise ValueError(
                "params.%s token %r is not allowed (letters, digits, "
                "dot, hyphen, underscore; max 64 chars, no leading "
                "dash/slash)" % (field, token))
        if token not in tokens:
            tokens.append(token)
    if len(tokens) > limit:
        raise ValueError("params.%s accepts at most %d tokens"
                         % (field, limit))
    return tokens


def nuclei_template_args(params):
    """Safe nuclei template restriction knob (fullscale 2026-12-15
    finding 5). Structured params only - extraArgs stay refused:
      templateTags:     list/comma-string -> -tags a,b
      templateSeverity: subset of NUCLEI_SEVERITIES -> -severity
      templateIds:      list/comma-string -> -template-id a,b
    No params = no restriction flags (nuclei default template set,
    unchanged - silently narrowing to info/low/medium would hide
    high/critical findings). Returns (extra_argv, applied_dict)."""
    params = params or {}
    tags = _nuclei_tokens(params.get("templateTags"),
                          "templateTags", 20)
    ids = _nuclei_tokens(params.get("templateIds"),
                         "templateIds", 50)
    severity = [s.lower() for s in _nuclei_tokens(
        params.get("templateSeverity"), "templateSeverity", 6)]
    bad = [s for s in severity if s not in NUCLEI_SEVERITIES]
    if bad:
        raise ValueError(
            "params.templateSeverity must be a subset of %s (got %s)"
            % (",".join(NUCLEI_SEVERITIES), ",".join(bad)))
    argv, applied = [], {}
    if tags:
        argv += ["-tags", ",".join(tags)]
        applied["templateTags"] = tags
    if severity:
        argv += ["-severity", ",".join(severity)]
        applied["templateSeverity"] = severity
    if ids:
        argv += ["-template-id", ",".join(ids)]
        applied["templateIds"] = ids
    return argv, applied


CAPA_RULES_URL = ("https://github.com/mandiant/capa-rules/"
                  "archive/refs/heads/master.zip")


def ensure_capa_rules(home=None, downloader=None):
    """pip flare-capa ships NO rules (live exit 10, 2026-12-15).
    Fetch the official capa-rules archive once into
    ~/.inspecto-wand/tools/capa-rules and return that dir, or
    None when the download fails (caller then runs bare capa and
    its own error stands)."""
    home = home or os.path.expanduser("~")
    dest = os.path.join(home, ".inspecto-wand", "tools",
                        "capa-rules")
    if os.path.isdir(dest) and os.listdir(dest):
        return dest
    try:
        import io
        import urllib.request
        import zipfile
        if downloader is not None:
            data = downloader(CAPA_RULES_URL)
        else:
            req = urllib.request.Request(
                CAPA_RULES_URL,
                headers={"User-Agent": "inspecto-wand"})
            with urllib.request.urlopen(req, timeout=120) as fh:
                data = fh.read()
        staging = dest + ".staging"
        if os.path.isdir(staging):
            shutil.rmtree(staging)
        os.makedirs(staging)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                parts = name.split("/", 1)
                if len(parts) < 2 or not parts[1]:
                    continue
                rel = os.path.normpath(parts[1])
                if rel.startswith("..") or os.path.isabs(rel):
                    continue
                out = os.path.join(staging, rel)
                if name.endswith("/"):
                    os.makedirs(out, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(out),
                                exist_ok=True)
                    with zf.open(name) as src, open(out, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        if os.path.isdir(dest):
            shutil.rmtree(dest)
        os.rename(staging, dest)
        return dest if os.listdir(dest) else None
    except Exception:
        return None


CAPA_SIGS_URL = ("https://github.com/mandiant/capa/archive/"
                 "refs/heads/master.zip")


def ensure_capa_sigs(home=None, downloader=None):
    """pip capa also lacks FLIRT signatures (live OSError
    site-packages/sigs missing, 2026-12-15). Fetch sigs/ from
    the official capa repo once into tools/capa-sigs."""
    home = home or os.path.expanduser("~")
    dest = os.path.join(home, ".inspecto-wand", "tools",
                        "capa-sigs")
    if os.path.isdir(dest) and os.listdir(dest):
        return dest
    try:
        import io
        import urllib.request
        import zipfile
        if downloader is not None:
            data = downloader(CAPA_SIGS_URL)
        else:
            req = urllib.request.Request(
                CAPA_SIGS_URL,
                headers={"User-Agent": "inspecto-wand"})
            with urllib.request.urlopen(req, timeout=300) as fh:
                data = fh.read()
        os.makedirs(dest, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if "/sigs/" not in name or name.endswith("/"):
                    continue
                rel = os.path.normpath(
                    name.split("/sigs/", 1)[1])
                if rel.startswith("..") or os.path.isabs(rel):
                    continue
                out = os.path.join(dest, rel)
                os.makedirs(os.path.dirname(out), exist_ok=True)
                with zf.open(name) as src, open(out, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        return dest if os.listdir(dest) else None
    except Exception:
        return None


def parse_tool_output(tool, stdout):
    """Structured findings from tool stdout. JSON-lines for the
    ProjectDiscovery family, one JSON object for ffuf/dalfox."""
    findings = []
    text = stdout or ""
    if tool in ("gau", "waybackurls"):
        seen = set()
        for line in text.splitlines():
            url = line.strip()
            if url.startswith(("http://", "https://")) and url not in seen:
                seen.add(url)
                findings.append({"tool": tool, "url": url})
                if len(findings) >= 1000:
                    break
        return findings
    if tool in ("ffuf", "dalfox"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict):
            for item in data.get("results") or []:
                findings.append({"tool": tool, **{
                    k: item.get(k) for k in
                    ("url", "status", "length", "words", "lines",
                     "host", "input") if item.get(k) is not None}})
            return findings
        if isinstance(data, list):
            return [{"tool": tool, "raw": item} for item in data[:500]]
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if tool == "nuclei":
            findings.append({
                "tool": tool,
                "template": item.get("template-id"),
                "name": (item.get("info") or {}).get("name"),
                "severity": (item.get("info") or {}).get("severity"),
                "matchedAt": item.get("matched-at") or item.get("host"),
                "type": item.get("type")})
        elif tool == "httpx":
            findings.append({
                "tool": tool, "url": item.get("url"),
                "status": item.get("status_code"),
                "title": item.get("title"),
                "tech": item.get("tech")})
        elif tool == "subfinder":
            findings.append({"tool": tool, "host": item.get("host"),
                             "source": item.get("source")})
        elif tool == "katana":
            req = item.get("request") or {}
            findings.append({"tool": tool,
                             "url": req.get("endpoint") or item.get("url"),
                             "method": req.get("method")})
        elif tool == "hakrawler":
            findings.append({"tool": tool,
                             "url": item.get("URL") or item.get("url"),
                             "source": item.get("Source")})
        elif tool == "dalfox":
            findings.append({"tool": tool, "raw": item})
        elif tool == "asnmap":
            findings.append({
                "tool": tool, "input": item.get("input"),
                "asNumber": item.get("as_number"),
                "asName": item.get("as_name"),
                "asCountry": item.get("as_country"),
                "asRange": item.get("as_range") or []})
        elif tool == "naabu":
            findings.append({"tool": tool, "host": item.get("host"),
                             "ip": item.get("ip"),
                             "port": item.get("port")})
        else:
            findings.append({"tool": tool, "raw": item})
        if len(findings) >= 1000:
            break
    return findings


def _wand_install():
    """Lazy wand_install import that works from any cwd (the update
    engine lives there; it imports this module, so no top-level
    import here - that would be circular)."""
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)
    import wand_install
    return wand_install


# --------------------------------------------------------------------------
# Ultimate Wand helpers: isolated A/B browser profiles, download handoff
# verification, SMS OTP polling. Pure helpers first so the parsing and
# freshness rules are testable without a browser or a network.
# Secrets rule for all three: config may carry paths and one OTP URL;
# results/audit never carry the OTP URL, message text, or (unless the
# caller explicitly reveals a FRESH code) the code itself.
# --------------------------------------------------------------------------
BROWSER_PROFILE_NAMES = ("profile-a", "profile-b")


def normalize_browser_profile(value):
    """'a'/'b'/'profile-a'/'profile-b' -> canonical name, else None.
    Deliberately a closed set: the profile name becomes a directory
    under the work folder, so free-form names are a traversal hole."""
    name = str(value or "").strip().lower()
    if name in ("a", "profile-a"):
        return "profile-a"
    if name in ("b", "profile-b"):
        return "profile-b"
    return None


def browser_candidate_paths(family=None, env=None, system=None):
    """Ordered (family, candidate) browser locations. Candidates are
    bare names (PATH lookup) or absolute paths (existence check).
    Edge first: it is the owner's daily browser."""
    env = os.environ if env is None else env
    system = platform.system() if system is None else system
    families = {
        "edge": ["msedge", "microsoft-edge", "microsoft-edge-stable"],
        "chrome": ["chrome", "google-chrome", "google-chrome-stable",
                   "chromium", "chromium-browser"],
        "chromium": ["chromium", "chromium-browser", "google-chrome",
                     "chrome"],
    }
    if system == "Windows":
        roots = [env.get("ProgramFiles"), env.get("ProgramFiles(x86)"),
                 env.get("LOCALAPPDATA")]
        rel = {
            "edge": os.path.join("Microsoft", "Edge", "Application",
                                 "msedge.exe"),
            "chrome": os.path.join("Google", "Chrome", "Application",
                                   "chrome.exe"),
            "chromium": os.path.join("Chromium", "Application",
                                     "chrome.exe"),
        }
        for fam in families:
            families[fam] = [os.path.join(r, rel[fam])
                             for r in roots if r] + families[fam]
    elif system == "Darwin":
        families["edge"].insert(
            0, "/Applications/Microsoft Edge.app/Contents/MacOS/"
               "Microsoft Edge")
        families["chrome"].insert(
            0, "/Applications/Google Chrome.app/Contents/MacOS/"
               "Google Chrome")
        families["chromium"].insert(
            0, "/Applications/Chromium.app/Contents/MacOS/Chromium")
    order = [family] if family in families else ["edge", "chrome"]
    return [(fam, cand) for fam in order for cand in families[fam]]


def extract_otp_code(text):
    """Verification code from an SMS body, or None. Context first
    ('code is 123456'), then a bare 4-8 digit run, preferring 6 digits
    (the common OTP length) over incidental numbers."""
    body = str(text or "")
    match = re.search(
        r"(?i)(?:code|otp|pin|verification|verify|passcode)"
        r"[^\d]{0,24}(\d{4,8})\b", body)
    if match:
        return match.group(1)
    runs = re.findall(r"\b(\d{4,8})\b", body)
    if not runs:
        return None
    for run in runs:
        if len(run) == 6:
            return run
    return max(runs, key=len)


def parse_received_at(value):
    """Epoch float from epoch seconds/ms, a numeric string, or an
    ISO-8601 timestamp; None when unknowable (freshness then cannot
    be proven and callers must say so, not guess)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        epoch = float(value)
        return epoch / 1000.0 if epoch > 1e12 else epoch
    text = str(value).strip()
    if not text:
        return None
    try:
        return parse_received_at(float(text))
    except ValueError:
        pass
    try:
        parsed = datetime.datetime.fromisoformat(
            text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.timestamp()


def normalize_otp_payload(data):
    """Telnyx-style /latest payloads -> {text, receivedAt}. Accepts a
    flat object, {message|latest|data: {...}}, {messages: [...]}, or
    plain text. Text stays internal: callers return codeLength only."""
    if isinstance(data, str):
        return {"text": data, "receivedAt": None}
    if not isinstance(data, dict):
        return {"text": "", "receivedAt": None}
    candidate = data
    for key in ("message", "latest", "data"):
        if isinstance(data.get(key), dict):
            candidate = data[key]
            break
    else:
        messages = data.get("messages")
        if isinstance(messages, list) and messages:
            dicts = [m for m in messages if isinstance(m, dict)]
            if dicts:
                candidate = max(
                    dicts,
                    key=lambda m: parse_received_at(
                        m.get("received_at") or m.get("receivedAt")
                        or m.get("timestamp")) or 0)
    text = ""
    for key in ("text", "body", "message", "content"):
        if isinstance(candidate.get(key), str) and candidate[key]:
            text = candidate[key]
            break
    received = None
    for key in ("received_at", "receivedAt", "timestamp", "at",
                "created_at", "createdAt"):
        received = parse_received_at(candidate.get(key))
        if received is not None:
            break
    return {"text": text, "receivedAt": received}


# --------------------------------------------------------------------------
# Legacy lock file + system process listing (shared with Setup GUI).
# --------------------------------------------------------------------------
def clear_legacy_lock_file(config_dir):
    """Delete a legacy INSPECTO-KILL latch if present. It is never
    honoured - there is no lock - this is pure cleanup so an old
    file cannot confuse a human or an old build. Returns True when
    a file was removed."""
    try:
        os.remove(os.path.join(str(config_dir), LEGACY_LOCK_FILENAME))
        return True
    except OSError:
        return False


def _default_process_runner(argv, timeout=20):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=timeout, **hidden_process_kwargs())


def list_system_processes(runner=None, os_name=None):
    """[{pid, name, commandLine}] for every process we may see.
    Windows: CIM (command lines need it; tasklist hides them).
    POSIX: ps. Returns [] when listing is unavailable - callers
    that must prove old companions are gone treat [] after a kill
    round as unverified, never as proof on its own (see GUI)."""
    runner = runner or _default_process_runner
    if (os_name or os.name) == "nt":
        script = ("Get-CimInstance Win32_Process | Select-Object "
                   "ProcessId,Name,CommandLine | ConvertTo-Json "
                   "-Compress")
        try:
            out = runner(["powershell", "-NoProfile", "-WindowStyle",
                          "Hidden", "-Command", script])
            data = json.loads((out.stdout or "").strip() or "[]")
        except Exception:
            return []
        if isinstance(data, dict):
            data = [data]
        rows = []
        for row in data if isinstance(data, list) else []:
            if isinstance(row, dict) and isinstance(
                    row.get("ProcessId"), int):
                rows.append({"pid": row["ProcessId"],
                             "name": str(row.get("Name") or ""),
                             "commandLine": str(
                                 row.get("CommandLine") or "")})
        return rows
    try:
        out = runner(["ps", "-eo", "pid=,comm=,args="])
    except Exception:
        return []
    rows = []
    for line in (out.stdout or "").splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        rows.append({"pid": int(parts[0]), "name": parts[1],
                     "commandLine": parts[2] if len(parts) > 2
                     else parts[1]})
    return rows


_COMPANION_EXE_NAMES = {
    "python", "python.exe", "pythonw", "pythonw.exe", "python3",
    "py", "py.exe", "pyw", "pyw.exe", "inspectowand",
    "inspectowand.exe", "inspecto-wand", "inspecto-wand.exe"}


def is_companion_process(proc):
    """True for a Wand companion process at ANY path/version: a
    python running inspecto_companion.py, or the packaged exe /
    inspecto_wand.py with --companion. The Setup GUI
    (inspecto_setup.pyw, no --companion) and unrelated processes
    that merely mention the filename in an argument (grep, an
    editor, a test harness shell) do not match: the interpreter /
    exe name must be a companion-capable binary and the script /
    flag must be a real argv token."""
    if not isinstance(proc, dict):
        return False
    cmd = str(proc.get("commandLine") or "")
    name = os.path.basename(str(proc.get("name") or "")).lower()
    if not name and cmd:
        first = cmd.strip().strip('"').split()[0] if cmd.strip() \
            else ""
        name = os.path.basename(first.strip('"')).lower()
    if name not in _COMPANION_EXE_NAMES \
            and not re.match(r"python3?\.\d+(\.exe)?$", name):
        return False
    tokens = [t.strip('"\'').lower()
              for t in re.split(r"\s+", cmd) if t.strip('"\'')]
    basenames = [os.path.basename(t.replace("\\", "/"))
                 for t in tokens]
    if "inspecto_companion.py" in basenames:
        return True
    if "--companion" in tokens and (
            name.startswith("inspecto")
            or "inspecto_wand.py" in basenames):
        return True
    return False


def find_companion_processes(processes, exclude_pids=()):
    excluded = {int(p) for p in exclude_pids if p}
    return [p for p in (processes or [])
            if p.get("pid") not in excluded
            and is_companion_process(p)]


def kill_process_pid(pid, runner=None, os_name=None):
    """Terminate one pid's whole tree, hidden. True when signalled."""
    runner = runner or _default_process_runner
    if (os_name or os.name) == "nt":
        try:
            out = runner(["taskkill", "/PID", str(int(pid)), "/T",
                          "/F"])
            return getattr(out, "returncode", 0) == 0
        except Exception:
            return False
    try:
        os.kill(int(pid), signal.SIGTERM)
    except OSError:
        return False
    return True


def terminate_companion_processes(lister=None, killer=None,
                                  exclude_pids=(), rounds=3,
                                  sleep=None, os_name=None):
    """Kill EVERY companion process (any path, any version) except
    exclude_pids, then re-list and retry survivors. This is the
    CONNECT/install replacement step: an old companion (live case:
    3.8.5 reporting killSwitched=true) must not keep winning the
    single-instance lock / heartbeat after a new build installs.
    Returns {killed:[pid], survivors:[proc], verified:bool}.
    verified is False when process listing itself is unavailable,
    so callers can say so instead of claiming a clean replace."""
    lister = lister or (lambda: list_system_processes(
        os_name=os_name))
    killer = killer or (lambda pid: kill_process_pid(
        pid, os_name=os_name))
    sleep = sleep or time.sleep
    excluded = {os.getpid()} | {int(p) for p in exclude_pids if p}
    killed = []
    survivors = []
    listed = False
    for round_no in range(max(1, rounds)):
        procs = lister()
        if procs:
            listed = True
        survivors = find_companion_processes(procs, excluded)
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
        survivors = find_companion_processes(procs, excluded)
    return {"killed": killed, "survivors": survivors,
            "verified": bool(listed and not survivors)}


# --------------------------------------------------------------------------
# companion_proxy: one-toggle gateway (SSH tunnel + sing-box).
#
# Owner order 2026-12-15: one toggle, Wand finds/installs the
# gateway itself. ON searches (in order) config gatewayDir /
# gateway.dir, ~/.inspecto-wand/gateway, the work folder, ~/Downloads
# and common locations for an existing package
# (start-gateway.ps1 + sing-box.exe + config.json, or a *gateway*.zip
# to unpack), downloads the official sing-box release into
# ~/.inspecto-wand/gateway when only the binary is missing, and
# generates a sing-box config from local gateway.ssh* config when no
# config.json exists. Secrets are never bundled, never accepted from
# the wire, and never returned: exit details come from the existing
# package or the owner's local config only. When the exit piece is
# genuinely absent ON returns a structured needsSetup naming the
# exact missing piece instead of guessing.
#
# Lanes/ports (existing package contract): 18789 = SSH dynamic
# forward (socks exit), 18080 = sing-box mixed inbound (the proxy
# browsers/apps point at), 19090 = sing-box clash API, lane
# "exit-vm". Health = all three ports answer + clash reports the
# exit-vm lane. OFF stops only pids Wand recorded in its pid file
# (a gateway the owner started by hand is reported, never killed).
# Everything starts hidden (CREATE_NO_WINDOW); no console windows.
# The gateway is a toggle service, not a job: Emergency stop does
# not kill it; proxy off does.
# --------------------------------------------------------------------------
GATEWAY_PORTS = (18789, 18080, 19090)
GATEWAY_SSH_SOCKS_PORT = 18789
GATEWAY_MIXED_PORT = 18080
GATEWAY_CLASH_PORT = 19090
GATEWAY_LANE = "exit-vm"
SINGBOX_RELEASES_API = ("https://api.github.com/repos/SagerNet/"
                        "sing-box/releases/latest")


def gateway_state_dir(home=None):
    return os.path.join(home or os.path.expanduser("~"),
                        ".inspecto-wand", "gateway")


def parse_singbox_config(data):
    """What Wand needs from a sing-box config.json, secret-free:
    inbound ports, clash port, outbound tags, and the local socks
    exit port (the SSH -D forward) when present. The clash secret
    is read for local health checks only and never returned."""
    info = {"inboundPorts": [], "clashPort": None, "laneTags": [],
            "socksExitPort": None, "clashSecret": ""}
    if not isinstance(data, dict):
        return info
    for inbound in data.get("inbounds") or []:
        if isinstance(inbound, dict) \
                and isinstance(inbound.get("listen_port"), int):
            info["inboundPorts"].append(inbound["listen_port"])
    clash = ((data.get("experimental") or {}).get("clash_api")
             or {})
    controller = str(clash.get("external_controller") or "")
    match = re.search(r":(\d+)$", controller)
    if match:
        info["clashPort"] = int(match.group(1))
    info["clashSecret"] = str(clash.get("secret") or "")
    for outbound in data.get("outbounds") or []:
        if not isinstance(outbound, dict):
            continue
        if outbound.get("tag"):
            info["laneTags"].append(str(outbound["tag"]))
        server = str(outbound.get("server") or "")
        if outbound.get("type") in ("socks", "socks5") and server \
                in ("127.0.0.1", "localhost", "::1") \
                and isinstance(outbound.get("server_port"), int):
            info["socksExitPort"] = outbound["server_port"]
    return info


def generate_singbox_config():
    """Secret-free sing-box config for the standard gateway shape:
    mixed inbound 18080, clash API 19090, exit-vm lane = socks to
    the SSH dynamic forward on 18789. The SSH exit itself (host,
    user, key) stays in local config / the ssh command, never in
    this file."""
    return {
        "log": {"level": "info", "timestamp": True},
        "inbounds": [{
            "type": "mixed", "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": GATEWAY_MIXED_PORT}],
        "outbounds": [
            {"type": "socks", "tag": GATEWAY_LANE,
             "server": "127.0.0.1",
             "server_port": GATEWAY_SSH_SOCKS_PORT,
             "version": "5"},
            {"type": "direct", "tag": "direct"}],
        "route": {"final": GATEWAY_LANE},
        "experimental": {"clash_api": {
            "external_controller":
                "127.0.0.1:%d" % GATEWAY_CLASH_PORT}},
    }


def tcp_port_open(port, timeout=0.6):
    try:
        with socket.create_connection(("127.0.0.1", int(port)),
                                      timeout=timeout):
            return True
    except OSError:
        return False


def clash_lane_state(port=GATEWAY_CLASH_PORT, secret="",
                     timeout=2.0, opener=None):
    """{ok, lane, now, type} from the clash API, or ok=False.
    Tries /proxies/exit-vm, then the /proxies index."""
    headers = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = "Bearer " + secret
    open_url = opener or urllib.request.urlopen
    for path in ("/proxies/" + GATEWAY_LANE, "/proxies"):
        req = urllib.request.Request(
            "http://127.0.0.1:%d%s" % (int(port), path),
            headers=headers)
        try:
            with open_url(req, timeout=timeout) as resp:
                data = json.loads(resp.read(262144).decode(
                    "utf-8", "replace") or "{}")
        except Exception:
            continue
        if path.endswith(GATEWAY_LANE) and isinstance(data, dict) \
                and (data.get("name") == GATEWAY_LANE
                     or data.get("type")):
            return {"ok": True, "lane": GATEWAY_LANE,
                    "now": data.get("now"),
                    "type": data.get("type")}
        proxies = (data or {}).get("proxies") \
            if isinstance(data, dict) else None
        if isinstance(proxies, dict) and GATEWAY_LANE in proxies:
            lane = proxies[GATEWAY_LANE] or {}
            return {"ok": True, "lane": GATEWAY_LANE,
                    "now": lane.get("now"),
                    "type": lane.get("type")}
    return {"ok": False, "lane": None, "now": None, "type": None}


def socks5_exit_ip(port, timeout=6.0, host="api.ipify.org"):
    """Exit IP through a local SOCKS5 port, stdlib only. Returns
    the IP string or None - never raises, never logs."""
    try:
        with socket.create_connection(("127.0.0.1", int(port)),
                                      timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            greeting = sock.recv(2)
            if len(greeting) < 2 or greeting[1] != 0:
                return None
            encoded = host.encode("idna")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(encoded)])
                         + encoded + (80).to_bytes(2, "big"))
            head = sock.recv(4)
            if len(head) < 4 or head[1] != 0:
                return None
            atyp = head[3]
            if atyp == 1:
                sock.recv(4)
            elif atyp == 3:
                length = sock.recv(1)
                if length:
                    sock.recv(length[0])
            elif atyp == 4:
                sock.recv(16)
            sock.recv(2)  # bound port
            sock.sendall(("GET / HTTP/1.0\r\nHost: %s\r\n"
                          "User-Agent: Inspecto-Wand\r\n\r\n"
                          % host).encode())
            chunks = []
            while sum(len(c) for c in chunks) < 8192:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            body = b"".join(chunks).split(b"\r\n\r\n", 1)[-1] \
                .decode("utf-8", "replace").strip()
            match = re.search(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b|"
                r"\b[0-9a-fA-F:]*:[0-9a-fA-F:]+\b", body)
            return match.group(0) if match else None
    except Exception:
        return None


def _singbox_asset_name(os_name=None, machine=None):
    system = (os_name or os.name)
    arch = (machine or platform.machine() or "").lower()
    arm = arch in ("arm64", "aarch64")
    if system == "nt":
        return "windows-arm64" if arm else "windows-amd64", ".zip"
    if system == "darwin" or platform.system() == "Darwin":
        return "darwin-arm64" if arm else "darwin-amd64", ".tar.gz"
    return "linux-arm64" if arm else "linux-amd64", ".tar.gz"


def download_singbox(dest_dir, opener=None, os_name=None,
                     machine=None):
    """Official sing-box release -> dest_dir/sing-box(.exe).
    Verifies the release asset sha256 digest when GitHub provides
    one. Returns the binary path; raises ValueError with the exact
    failure otherwise."""
    open_url = opener or urllib.request.urlopen
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "Inspecto-Wand/" + VERSION}
    req = urllib.request.Request(SINGBOX_RELEASES_API,
                                 headers=headers)
    with open_url(req, timeout=30) as resp:
        release = json.loads(resp.read(1048576).decode(
            "utf-8", "replace") or "{}")
    want, suffix = _singbox_asset_name(os_name, machine)
    asset = None
    candidates = [c for c in release.get("assets") or []
                  if want in str(c.get("name") or "")
                  and str(c.get("name") or "").endswith(suffix)
                  and "legacy" not in str(c.get("name") or "")]
    # Prefer the plain -<platform><suffix> asset over variants
    # (e.g. amd64v3) when both exist.
    for candidate in candidates:
        if str(candidate.get("name") or "").endswith(
                "-" + want + suffix):
            asset = candidate
            break
    if asset is None and candidates:
        asset = candidates[0]
    if not asset or not asset.get("browser_download_url"):
        raise ValueError(
            "no official sing-box %s asset in latest release %s"
            % (want, release.get("tag_name") or "?"))
    req = urllib.request.Request(
        asset["browser_download_url"],
        headers={"User-Agent": "Inspecto-Wand/" + VERSION})
    with open_url(req, timeout=120) as resp:
        blob = resp.read(268435456)
    digest = str(asset.get("digest") or "")
    if digest.startswith("sha256:"):
        actual = hashlib.sha256(blob).hexdigest()
        if actual != digest.split(":", 1)[1].strip().lower():
            raise ValueError(
                "sing-box download sha256 mismatch - refused")
    binary_name = "sing-box.exe" if (os_name or os.name) == "nt" \
        else "sing-box"
    payload = None
    if suffix == ".zip":
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for member in archive.namelist():
                if os.path.basename(member) == binary_name:
                    payload = archive.read(member)
                    break
    else:
        with tarfile.open(fileobj=io.BytesIO(blob),
                          mode="r:gz") as archive:
            for member in archive.getmembers():
                if os.path.basename(member.name) == binary_name \
                        and member.isfile():
                    handle = archive.extractfile(member)
                    payload = handle.read() if handle else None
                    break
    if not payload:
        raise ValueError("sing-box binary not found inside %s"
                         % asset.get("name"))
    os.makedirs(dest_dir, exist_ok=True)
    target = os.path.join(dest_dir, binary_name)
    tmp = target + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(payload)
    os.replace(tmp, target)
    if (os_name or os.name) != "nt":
        os.chmod(target, 0o755)
    return target


class GatewayManager:
    """One-toggle gateway lifecycle. All machine-touching seams
    (popen, process lister/killer, port/clash/socks probes,
    sing-box downloader, sleep/clock) are injectable for tests."""

    def __init__(self, config, fences=None, home=None, popen=None,
                 lister=None, killer=None, port_probe=None,
                 clash_probe=None, exit_ip_probe=None,
                 downloader=None, sleep=None, clock=None,
                 os_name=None):
        self.config = config or {}
        self.fences = list(fences or [])
        self.home = home or os.path.expanduser("~")
        self.state_dir = gateway_state_dir(self.home)
        self.pid_path = os.path.join(self.state_dir,
                                     "wand-gateway-pids.json")
        self.log_path = os.path.join(self.state_dir, "gateway.log")
        self._popen = popen or subprocess.Popen
        self._lister = lister or (
            lambda: list_system_processes(os_name=os_name))
        self._killer = killer or (
            lambda pid: kill_process_pid(pid, os_name=os_name))
        self._port_probe = port_probe or tcp_port_open
        self._clash_probe = clash_probe or clash_lane_state
        self._exit_ip_probe = exit_ip_probe or socks5_exit_ip
        self._downloader = downloader or (
            lambda dest: download_singbox(dest, os_name=os_name))
        self._sleep = sleep or time.sleep
        self._clock = clock or time.time
        self.os_name = os_name or os.name
        self._lock = threading.Lock()

    # -- config (local only; wire params never reach here) --------
    def _gateway_config(self):
        cfg = self.config.get("gateway")
        return cfg if isinstance(cfg, dict) else {}

    def _ssh_config(self):
        cfg = self._gateway_config()
        host = str(cfg.get("sshHost") or cfg.get("host") or "") \
            .strip()
        user = str(cfg.get("sshUser") or cfg.get("user") or "") \
            .strip()
        key = str(cfg.get("sshKey") or cfg.get("key") or "") \
            .strip()
        try:
            port = int(cfg.get("sshPort") or cfg.get("port") or 22)
        except (TypeError, ValueError):
            port = 22
        return {"host": host, "user": user, "key": key,
                "port": port}

    # -- discovery --------------------------------------------------
    def _candidate_roots(self):
        cfg = self._gateway_config()
        roots = []
        for value in (self.config.get("gatewayDir"),
                      cfg.get("dir"), cfg.get("gatewayDir")):
            if value:
                roots.append(os.path.expanduser(str(value)))
        roots.append(self.state_dir)
        for fence in self.fences:
            roots += [os.path.join(fence, "gateway"), fence]
        roots += [
            os.path.join(self.home, "Downloads"),
            os.path.join(self.home, "inspecto-gateway"),
            os.path.join(self.home, "gateway"),
            os.path.join(self.home, "Documents",
                         "inspecto-gateway"),
            os.path.join(self.home, "Desktop", "inspecto-gateway"),
            os.path.join(self.home, "Desktop"),
            os.path.dirname(os.path.abspath(__file__)),
            os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "gateway"),
        ]
        if self.os_name == "nt":
            roots += [r"C:\inspecto-work\gateway",
                      r"C:\inspecto-gateway", r"C:\gateway"]
        seen, unique = set(), []
        for root in roots:
            key = os.path.normcase(os.path.abspath(root)) \
                if root else ""
            if root and key not in seen:
                seen.add(key)
                unique.append(root)
        return unique

    @staticmethod
    def _package_files(folder):
        if not folder or not os.path.isdir(folder):
            return None
        files = {
            "dir": folder,
            "script": os.path.join(folder, "start-gateway.ps1"),
            "singbox": os.path.join(folder, "sing-box.exe"),
            "config": os.path.join(folder, "config.json"),
        }
        if not os.path.isfile(files["singbox"]):
            alt = os.path.join(folder, "sing-box")
            if os.path.isfile(alt):
                files["singbox"] = alt
        found = {k: (v if os.path.isfile(v) else None)
                 for k, v in files.items() if k != "dir"}
        if not any(found.values()):
            return None
        return {"dir": folder, **found}

    def find_package(self):
        """Best existing package: most of the trio present, in
        candidate-root order; one level of *gateway* subfolders in
        each root counts (Downloads/inspecto-gateway/...)."""
        best = None
        best_score = -1
        searched = []
        for root in self._candidate_roots():
            folders = [root]
            try:
                for entry in sorted(os.listdir(root)):
                    full = os.path.join(root, entry)
                    if os.path.isdir(full) and "gateway" in \
                            entry.lower():
                        folders.append(full)
            except OSError:
                pass
            for folder in folders:
                searched.append(folder)
                package = self._package_files(folder)
                if not package:
                    continue
                score = sum(1 for k in ("script", "singbox",
                                        "config")
                            if package.get(k))
                # A script or a config is the exit knowledge; a
                # lone sing-box binary is not a package.
                if not (package.get("script")
                        or package.get("config")):
                    continue
                if score > best_score:
                    best, best_score = package, score
                    if score == 3:
                        return best, searched
        return best, searched

    def _find_package_zip(self):
        for root in self._candidate_roots():
            try:
                entries = sorted(os.listdir(root))
            except OSError:
                continue
            for entry in entries:
                if "gateway" in entry.lower() \
                        and entry.lower().endswith(".zip"):
                    return os.path.join(root, entry)
        return None

    def _install_package_zip(self, zip_path):
        """Unpack a gateway zip into the state dir (zip-slip safe).
        Returns the package dict or None."""
        try:
            with zipfile.ZipFile(zip_path) as archive:
                names = archive.namelist()
                if not any(os.path.basename(n) in
                           ("start-gateway.ps1", "config.json")
                           for n in names):
                    return None
                os.makedirs(self.state_dir, exist_ok=True)
                root = os.path.realpath(self.state_dir)
                for member in archive.infolist():
                    target = os.path.realpath(os.path.join(
                        root, member.filename))
                    if target != root and not target.startswith(
                            root + os.sep):
                        continue
                    if member.is_dir():
                        os.makedirs(target, exist_ok=True)
                        continue
                    os.makedirs(os.path.dirname(target),
                                exist_ok=True)
                    with archive.open(member) as src, \
                            open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        except Exception:
            return None
        package = self._package_files(self.state_dir)
        if package:
            return package
        try:
            for entry in sorted(os.listdir(self.state_dir)):
                full = os.path.join(self.state_dir, entry)
                package = self._package_files(full)
                if package and (package.get("script")
                                or package.get("config")):
                    return package
        except OSError:
            pass
        return None

    # -- pid file -----------------------------------------------------
    def _read_pids(self):
        try:
            with open(self.pid_path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return {"pids": []}
        if not isinstance(data, dict) \
                or not isinstance(data.get("pids"), list):
            return {"pids": []}
        data["pids"] = [p for p in data["pids"]
                        if isinstance(p, dict)
                        and isinstance(p.get("pid"), int)]
        return data

    def _write_pids(self, records, package_dir=None):
        os.makedirs(self.state_dir, exist_ok=True)
        payload = {"pids": records, "packageDir": package_dir,
                   "startedAt": self._clock(),
                   "lane": GATEWAY_LANE,
                   "ports": list(GATEWAY_PORTS)}
        tmp = self.pid_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp, self.pid_path)
        return payload

    def _clear_pids(self):
        try:
            os.remove(self.pid_path)
        except OSError:
            pass

    # -- health -------------------------------------------------------
    def health(self, clash_secret=""):
        ports = {str(port): bool(self._port_probe(port))
                 for port in GATEWAY_PORTS}
        lane = {"ok": False, "lane": None, "now": None,
                "type": None}
        if ports[str(GATEWAY_CLASH_PORT)]:
            try:
                lane = self._clash_probe(GATEWAY_CLASH_PORT,
                                         clash_secret)
            except TypeError:
                lane = self._clash_probe(GATEWAY_CLASH_PORT)
        running = all(ports.values())
        return {"ports": ports, "portsUp": running,
                "lane": lane.get("lane") if lane.get("ok")
                else None,
                "laneOk": bool(lane.get("ok")),
                "laneNow": lane.get("now"),
                "healthy": bool(running and lane.get("ok"))}

    def _exit_ip(self):
        for port in (GATEWAY_MIXED_PORT, GATEWAY_SSH_SOCKS_PORT):
            try:
                ip = self._exit_ip_probe(port)
            except Exception:
                ip = None
            if ip:
                return ip
        return None

    def _clash_secret(self, package_dir=None):
        """Clash API secret from the local gateway config only
        (state dir / recorded package / gatewayDir), for health
        checks. Never returned or logged."""
        folders = [package_dir, self.state_dir,
                   self.config.get("gatewayDir"),
                   self._gateway_config().get("dir")]
        for folder in folders:
            if not folder:
                continue
            try:
                with open(os.path.join(str(folder), "config.json"),
                          encoding="utf-8") as fh:
                    secret = parse_singbox_config(
                        json.load(fh))["clashSecret"]
                if secret:
                    return secret
            except Exception:
                continue
        return ""

    def status(self, exit_ip=True):
        record = self._read_pids()
        health = self.health(
            self._clash_secret(record.get("packageDir")))
        ours = [p["pid"] for p in record["pids"]]
        running = bool(health["portsUp"] or health["laneOk"])
        out = {"ok": True, "action": "status",
               "running": running, "healthy": health["healthy"],
               "mode": "proxy" if running else "direct",
               "ports": health["ports"],
               "lane": health["lane"] or GATEWAY_LANE,
               "laneOk": health["laneOk"],
               "laneNow": health["laneNow"],
               "startedByWand": bool(ours),
               "pids": ours,
               "packageDir": record.get("packageDir"),
               "locked": False, "killSwitched": False}
        if running and exit_ip:
            ip = self._exit_ip()
            if ip:
                out["exitIp"] = ip
        return out

    # -- start --------------------------------------------------------
    def _spawn_hidden(self, argv, cwd):
        os.makedirs(self.state_dir, exist_ok=True)
        log = open(self.log_path, "ab")
        kwargs = {"cwd": cwd, "stdin": subprocess.DEVNULL,
                  "stdout": log, "stderr": log}
        kwargs.update(hidden_process_kwargs(self.os_name))
        if self.os_name == "nt":
            kwargs["creationflags"] = kwargs.get(
                "creationflags", 0) | CREATE_NO_WINDOW | getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            kwargs["start_new_session"] = True
        try:
            proc = self._popen(argv, **kwargs)
        finally:
            log.close()
        return proc

    def _gateway_process_pids(self, before):
        """New ssh/sing-box/powershell-gateway pids vs a snapshot -
        children a start script spawned detached are still ours."""
        found = []
        for proc in self._lister() or []:
            pid = proc.get("pid")
            if not pid or pid in before or pid == os.getpid():
                continue
            name = os.path.basename(
                str(proc.get("name") or "")).lower()
            cmd = str(proc.get("commandLine") or "").lower()
            kind = None
            if name in ("sing-box.exe", "sing-box") \
                    or "sing-box" in cmd:
                kind = "sing-box"
            elif name in ("ssh.exe", "ssh"):
                kind = "ssh-tunnel"
            elif "start-gateway" in cmd:
                kind = "gateway-script"
            if kind:
                found.append({"pid": pid, "kind": kind,
                              "startedAt": self._clock()})
        return found

    def on(self, timeout_sec=25):
        with self._lock:
            return self._on_locked(timeout_sec)

    def _on_locked(self, timeout_sec):
        current = self.status(exit_ip=False)
        if current["healthy"]:
            out = self.status()
            out["action"] = "on"
            out["alreadyRunning"] = True
            return out
        package, searched = self.find_package()
        installed_from = None
        if not package or not (package.get("script")
                               or package.get("config")):
            zip_path = self._find_package_zip()
            if zip_path:
                package = self._install_package_zip(zip_path) \
                    or package
                if package:
                    installed_from = zip_path
        ssh = self._ssh_config()
        have_ssh = bool(ssh["host"] and ssh["user"])
        missing = []
        clash_secret = ""
        config_info = None
        if package and package.get("config"):
            try:
                with open(package["config"],
                          encoding="utf-8") as fh:
                    config_info = parse_singbox_config(
                        json.load(fh))
                clash_secret = config_info["clashSecret"]
            except Exception as exc:
                return {"ok": False, "action": "on",
                        "running": False, "mode": "direct",
                        "needsSetup": True,
                        "missing": ["readable sing-box config.json "
                                    "at %s (%s)"
                                    % (package["config"], exc)],
                        "searched": searched,
                        "locked": False, "killSwitched": False}
        # Decide the exit route before starting anything.
        use_script = bool(package and package.get("script"))
        if not package and not have_ssh:
            missing.append(
                "gateway package (start-gateway.ps1 + config.json) "
                "in gatewayDir, ~/.inspecto-wand/gateway, the work "
                "folder or ~/Downloads - or gateway.sshHost + "
                "gateway.sshUser (+ sshKey) in the local Wand "
                "config")
        elif package and not use_script and not have_ssh:
            needs_tunnel = config_info and \
                config_info["socksExitPort"]
            if needs_tunnel or not package.get("config"):
                missing.append(
                    "SSH exit for the tunnel: start-gateway.ps1 in "
                    "the gateway package, or gateway.sshHost + "
                    "gateway.sshUser (+ sshKey) in the local Wand "
                    "config")
        if missing:
            return {"ok": False, "action": "on", "running": False,
                    "mode": "direct", "needsSetup": True,
                    "missing": missing, "searched": searched,
                    "found": package,
                    "locked": False, "killSwitched": False}
        package_dir = package["dir"] if package else self.state_dir
        os.makedirs(package_dir, exist_ok=True)
        # sing-box binary: existing package first, official
        # download into ~/.inspecto-wand/gateway when missing.
        singbox = package.get("singbox") if package else None
        downloaded = None
        if not singbox:
            state_binary = os.path.join(
                self.state_dir,
                "sing-box.exe" if self.os_name == "nt"
                else "sing-box")
            if os.path.isfile(state_binary):
                singbox = state_binary
            else:
                try:
                    singbox = self._downloader(self.state_dir)
                    downloaded = singbox
                except Exception as exc:
                    return {"ok": False, "action": "on",
                            "running": False, "mode": "direct",
                            "needsSetup": True,
                            "missing": ["sing-box binary "
                                        "(official download "
                                        "failed: %s)" % exc],
                            "searched": searched,
                            "locked": False,
                            "killSwitched": False}
            # A start script expects sing-box beside it.
            if use_script and singbox and os.path.dirname(
                    os.path.abspath(singbox)) != os.path.abspath(
                        package_dir):
                beside = os.path.join(
                    package_dir, os.path.basename(singbox))
                try:
                    shutil.copyfile(singbox, beside)
                except OSError:
                    pass
        # Config: existing first; generate secret-free only when
        # the SSH exit is known locally.
        config_path = package.get("config") if package else None
        generated = False
        if not config_path and not use_script:
            config_path = os.path.join(self.state_dir,
                                       "config.json")
            with open(config_path, "w", encoding="utf-8") as fh:
                json.dump(generate_singbox_config(), fh, indent=2)
            generated = True
        before = {p.get("pid") for p in self._lister() or []}
        started = []
        try:
            if use_script:
                proc = self._spawn_hidden(
                    ["powershell", "-NoProfile", "-WindowStyle",
                     "Hidden", "-ExecutionPolicy", "Bypass",
                     "-File", package["script"]], package_dir)
                started.append({"pid": proc.pid,
                                "kind": "gateway-script",
                                "startedAt": self._clock()})
            else:
                if have_ssh:
                    argv = ["ssh", "-N", "-T",
                            "-D", "127.0.0.1:%d"
                            % GATEWAY_SSH_SOCKS_PORT,
                            "-o", "ExitOnForwardFailure=yes",
                            "-o", "ServerAliveInterval=30",
                            "-o", "ServerAliveCountMax=3",
                            "-o", "StrictHostKeyChecking=accept-new",
                            "-o", "BatchMode=yes",
                            "-p", str(ssh["port"])]
                    if ssh["key"]:
                        argv += ["-i", os.path.expanduser(
                            ssh["key"])]
                    argv.append("%s@%s" % (ssh["user"],
                                           ssh["host"]))
                    proc = self._spawn_hidden(argv, package_dir)
                    started.append({"pid": proc.pid,
                                    "kind": "ssh-tunnel",
                                    "startedAt": self._clock()})
                proc = self._spawn_hidden(
                    [singbox, "run", "-c", config_path],
                    package_dir)
                started.append({"pid": proc.pid,
                                "kind": "sing-box",
                                "startedAt": self._clock()})
        except Exception as exc:
            self._stop_records(started)
            return {"ok": False, "action": "on", "running": False,
                    "mode": "direct",
                    "error": "gateway start failed: %s" % exc,
                    "packageDir": package_dir,
                    "locked": False, "killSwitched": False}
        # Health wait: ports + clash lane, bounded.
        deadline = self._clock() + max(1.0, min(
            float(timeout_sec or 25), 90.0))
        health = self.health(clash_secret)
        while not health["healthy"] \
                and self._clock() < deadline:
            self._sleep(0.5)
            health = self.health(clash_secret)
        # Adopt detached children the script spawned.
        known = {r["pid"] for r in started}
        for record in self._gateway_process_pids(before):
            if record["pid"] not in known:
                started.append(record)
                known.add(record["pid"])
        if not health["healthy"]:
            self._stop_records(started)
            return {"ok": False, "action": "on", "running": False,
                    "mode": "direct",
                    "error": "gateway did not become healthy "
                             "(ports %s, laneOk %s) - see %s"
                             % (health["ports"], health["laneOk"],
                                self.log_path),
                    "ports": health["ports"],
                    "lane": GATEWAY_LANE,
                    "laneOk": health["laneOk"],
                    "packageDir": package_dir,
                    "locked": False, "killSwitched": False}
        self._write_pids(started, package_dir)
        out = self.status()
        out.update({"action": "on", "ok": True, "running": True,
                    "healthy": True, "mode": "proxy",
                    "packageDir": package_dir,
                    "startedByWand": True,
                    "pids": [r["pid"] for r in started]})
        if downloaded:
            out["singboxDownloadedTo"] = downloaded
        if generated:
            out["configGenerated"] = config_path
        if installed_from:
            out["installedFrom"] = installed_from
        return out

    # -- stop ---------------------------------------------------------
    def _stop_records(self, records):
        stopped, skipped = [], []
        live = {p.get("pid"): p for p in self._lister() or []}
        for record in records or []:
            pid = record.get("pid")
            proc = live.get(pid)
            if proc is not None:
                name = os.path.basename(
                    str(proc.get("name") or "")).lower()
                cmd = str(proc.get("commandLine") or "").lower()
                gatewayish = name in (
                    "sing-box.exe", "sing-box", "ssh.exe", "ssh",
                    "powershell.exe", "powershell", "pwsh.exe",
                    "pwsh") or "sing-box" in cmd \
                    or "start-gateway" in cmd
                if not gatewayish:
                    # Pid was reused by something else; never kill
                    # a process Wand did not start.
                    skipped.append(pid)
                    continue
            if self._killer(pid):
                stopped.append(pid)
            else:
                skipped.append(pid)
        return stopped, skipped

    def off(self):
        with self._lock:
            record = self._read_pids()
            records = record["pids"]
            if not records:
                health = self.health(self._clash_secret())
                if health["portsUp"] or health["laneOk"]:
                    return {"ok": False, "action": "off",
                            "running": True, "mode": "proxy",
                            "ports": health["ports"],
                            "lane": GATEWAY_LANE,
                            "laneOk": health["laneOk"],
                            "note": "gateway is running but was "
                                    "not started by Wand; left "
                                    "untouched (Wand only stops "
                                    "its own pids)",
                            "locked": False,
                            "killSwitched": False}
                return {"ok": True, "action": "off",
                        "running": False, "mode": "direct",
                        "stopped": [],
                        "locked": False, "killSwitched": False}
            stopped, skipped = self._stop_records(records)
            self._clear_pids()
            for _ in range(10):
                health = self.health()
                if not health["portsUp"]:
                    break
                self._sleep(0.3)
            health = self.health()
            still = bool(health["portsUp"] or health["laneOk"])
            return {"ok": not still, "action": "off",
                    "running": still,
                    "mode": "proxy" if still else "direct",
                    "stopped": stopped, "skipped": skipped,
                    "ports": health["ports"],
                    "lane": GATEWAY_LANE,
                    "laneOk": health["laneOk"],
                    "locked": False, "killSwitched": False}


class Companion:
    def __init__(self, config, progress_cb=None, process_registry=None):
        self.config = config
        self.fences = [os.path.realpath(f) for f in config.get("fences") or []]
        self.profiles = config.get("profiles") or {}
        self.progress_cb = progress_cb or (lambda cid, step, status, line: None)
        self.jobs_done = 0
        self.last_job_at = None
        self.started_at = time.time()
        # Room 3: command execution is multi-threaded (short/long
        # lanes), so shared counters, the audit file, the OAST
        # registry and cron state all get real locks.
        self._state_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._oast_lock = threading.RLock()
        self._cron_lock = threading.RLock()
        self.dispatcher = None  # set by main(); heartbeat reads it
        self.oast_listener = None
        # Emergency stop registry: every subprocess this companion
        # spawns registers here (shared with wand_install in this
        # process). Injectable for tests.
        self.processes = process_registry or shared_process_registry()
        self._stop_watcher_stop = threading.Event()
        self._stop_watcher_thread = None
        self._browser_profiles = {}  # name -> launch record + Popen
        self._profile_lock = threading.Lock()
        config.pop("companionLocked", None)  # lock config removed
        clear_legacy_lock_file(self._config_dir())
        self._gateway = None
        self.cron_entries = list(config.get("cron") or [])
        self._load_cron_file()
        self._ensure_tool_update_cron()

    def _ensure_tool_update_cron(self):
        """Built-in daily tool update scan (Danny 2026-12-14).
        Registered by the companion itself so it runs even when no
        agent is awake; config toolUpdateCheck=false turns the scan
        off, toolAutoUpdate=true lets it install new versions.
        Defaults: scan on, auto-update off until the owner ticks it
        in Setup (the tick is the install consent, saved to config).
        """
        if self.config.get("toolUpdateCheck") is False:
            self.cron_entries = [e for e in self.cron_entries
                                 if e.get("kind") != "tool-update"]
            return
        if any(e.get("kind") == "tool-update"
               for e in self.cron_entries):
            return
        interval = int(self.config.get("toolUpdateIntervalSec")
                       or 86400)
        self.cron_entries.append({
            "name": "wand-tool-update", "kind": "tool-update",
            "intervalSec": max(3600, interval), "enabled": True,
            "lastRunAt": 0})
        self._save_cron_file()

    def _note_job_done(self):
        with self._state_lock:
            self.jobs_done += 1
            self.last_job_at = time.time()

    # -- safety helpers ----------------------------------------------------
    def _config_dir(self):
        return self.config.get("_configDir") or os.path.expanduser("~")

    def lock_path(self):
        """Path of the LEGACY latch file (deleted, never honoured)."""
        return os.path.join(self._config_dir(), LEGACY_LOCK_FILENAME)

    def locked(self):
        """Compat field only: there is no lock. Always False."""
        return False

    def kill_switched(self):
        """Compat field only: there is no kill switch. Always False."""
        return False

    def emergency_stop(self, reason="owner"):
        """ONE-SHOT stop (Danny 2026-12-15): terminate every
        running companion-owned subprocess tree (exec, job steps,
        tool runs/installs, browser profiles), cancel queued
        commands, stop the OAST listener. One-shot only: it stops
        current work, creates no latch, and the next command runs
        normally. A legacy INSPECTO-KILL file is deleted if present
        (it never blocks anything). Local owner control only - this is
        deliberately not in the wire dispatch table."""
        queued = [0]

        def snapshot_queued(generation):
            if self.dispatcher is not None:
                queued[0] = self.dispatcher.queued_before(generation)

        clear_legacy_lock_file(self._config_dir())
        result = self.processes.stop_all(on_bump=snapshot_queued)
        queued = queued[0]
        # Browser profile records for browsers just terminated.
        browsers = 0
        with self._profile_lock:
            for profile, record in list(
                    self._browser_profiles.items()):
                if record["process"].poll() is not None:
                    browsers += 1
                    del self._browser_profiles[profile]
        oast_stopped = False
        if self.oast_listener is not None \
                and self.oast_listener.running:
            self.oast_listener.stop()
            oast_stopped = True
        out = {"stoppedProcesses": result["stopped"],
               "queuedCancelled": queued,
               "browsersStopped": browsers,
               "oastStopped": oast_stopped,
               "kinds": result["kinds"],
               "generation": result["generation"],
               "locked": False, "killSwitched": False}
        self.audit({"ts": time.time(), "kind": "emergency_stop",
                    "reason": reason, **out})
        return out

    # -- GUI stop-request channel -------------------------------------------
    def stop_request_path(self):
        return os.path.join(self._config_dir(), STOP_REQUEST_FILENAME)

    def stop_ack_path(self):
        return os.path.join(self._config_dir(), STOP_ACK_FILENAME)

    def poll_stop_request(self):
        """Consume one GUI stop request if present; returns the ack
        dict written, or None. A request older than this companion
        is stale (written while no companion ran) and must not kill
        fresh work - it is acked as stale with stopped 0."""
        path = self.stop_request_path()
        try:
            with open(path, encoding="utf-8") as fh:
                request = json.load(fh)
        except (OSError, ValueError):
            return None
        try:
            os.remove(path)
        except OSError:
            pass
        if not isinstance(request, dict):
            request = {}
        requested_at = request.get("requestedAt")
        stale = not isinstance(requested_at, (int, float)) or \
            requested_at < self.started_at - 2
        if stale:
            ack = {"nonce": request.get("nonce"), "stale": True,
                   "stoppedProcesses": 0, "queuedCancelled": 0,
                   "locked": False, "killSwitched": False}
        else:
            ack = {"nonce": request.get("nonce"), "stale": False,
                   **self.emergency_stop(reason="gui")}
        ack["ackAt"] = time.time()
        try:
            tmp = self.stop_ack_path() + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(ack, fh)
            os.replace(tmp, self.stop_ack_path())
        except OSError:
            pass
        return ack

    def start_stop_watcher(self, poll_sec=0.25):
        """Watch for GUI Emergency stop requests on its own thread,
        so a stop lands even while every worker lane is busy."""
        if self._stop_watcher_thread is not None:
            return self._stop_watcher_thread

        def watch():
            while not self._stop_watcher_stop.is_set():
                try:
                    self.poll_stop_request()
                except Exception:
                    pass
                self._stop_watcher_stop.wait(poll_sec)

        self._stop_watcher_thread = threading.Thread(
            target=watch, daemon=True, name="wand-stop-watcher")
        self._stop_watcher_thread.start()
        return self._stop_watcher_thread

    def stop_stop_watcher(self):
        self._stop_watcher_stop.set()

    def in_fence(self, path):
        real = os.path.realpath(path)
        return any(real == f or real.startswith(f + os.sep) for f in self.fences)

    def require_fence(self, path):
        if not self.fences:
            raise ValueError("no fences configured - companion is read-only by default")
        if not self.in_fence(path):
            raise ValueError("path outside fence: " + path)
        return os.path.realpath(path)

    def allowed(self, profile, argv):
        prefixes = self.profiles.get(profile)
        if not prefixes:
            return False
        return any(argv[: len(p)] == p for p in prefixes)

    def audit(self, record):
        path = self.config.get("auditLog")
        if not path:
            return
        try:
            with self._audit_lock:
                with open(path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")
        except OSError:
            pass

    # -- execution ---------------------------------------------------------
    def run_argv(self, profile, argv, cwd=None, env=None, timeout=120):
        if not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a non-empty list of strings")
        if not self.allowed(profile, argv):
            raise ValueError("argv not allowed in profile %r: %s"
                             % (profile, " ".join(argv[:4])))
        workdir = self.require_fence(cwd) if cwd else (self.fences[0] if self.fences else None)
        full_env = dict(os.environ)
        for k, v in (env or {}).items():
            full_env[str(k)] = str(v)
        started = time.time()
        try:
            proc = run_tracked(executable_argv(argv),
                               registry=self.processes, kind="exec",
                               label="%s:%s" % (profile, argv[0]),
                               cwd=workdir, env=full_env,
                               timeout=timeout)
            out, err, code = proc.stdout, proc.stderr, proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            code, timed_out = None, True
        except FileNotFoundError:
            out, err, code, timed_out = "", "executable not found: " + argv[0], None, False
        duration = round(time.time() - started, 3)
        self._note_job_done()
        self.audit({"ts": time.time(), "profile": profile,
                    "argvSha256": hashlib.sha256(json.dumps(argv).encode()).hexdigest(),
                    "exitCode": code, "durationSec": duration,
                    "timedOut": timed_out})
        return {"exitCode": code, "timedOut": timed_out,
                "stdout": out[:MAX_OUTPUT], "stderr": err[:MAX_OUTPUT],
                "stdoutTruncated": len(out) > MAX_OUTPUT,
                "durationSec": duration, "cwd": workdir}

    # -- command handlers --------------------------------------------------
    def cmd_exec(self, params, _cid=None):
        return self.run_argv(params.get("profile") or "dev",
                             params.get("argv") or [],
                             cwd=params.get("cwd"), env=params.get("env"),
                             timeout=params.get("timeout") or 120)

    def cmd_job(self, params, cid=None):
        """Job protocol: setup recipes (idempotent check/install), steps,
        streaming progress, artifact bundle with hashes, honest partial
        failure (stops at first failing step unless continueOnError)."""
        profile = params.get("profile") or "dev"
        results = []
        job_started = time.time()
        generation = self.processes.current_generation()

        def finish(out):
            self.audit({"ts": time.time(), "kind": "job",
                        "profile": profile, "ok": out["ok"],
                        "stage": out.get("stage"),
                        "steps": len(params.get("steps") or []),
                        "exitCode": 0 if out["ok"] else 1,
                        "durationSec": round(time.time() - job_started, 3)})
            return out
        for i, setup in enumerate(params.get("setup") or []):
            self.processes.check_generation(generation)
            check = setup.get("checkArgv") or []
            probe = self.run_argv(profile, check, cwd=params.get("cwd"),
                                  timeout=setup.get("timeout") or 60)
            if probe["exitCode"] == 0:
                results.append({"setup": setup.get("name"), "skipped": True,
                                "reason": "check passed - already installed"})
                self.progress_cb(cid, "setup:%s" % setup.get("name"),
                                 "skipped", "already present")
                continue
            self.progress_cb(cid, "setup:%s" % setup.get("name"),
                             "running", "installing")
            installed = self.run_argv(profile, setup.get("installArgv") or [],
                                      cwd=params.get("cwd"),
                                      timeout=setup.get("timeout") or 900)
            results.append({"setup": setup.get("name"), "skipped": False,
                            "install": installed})
            self.progress_cb(cid, "setup:%s" % setup.get("name"),
                             "done" if installed["exitCode"] == 0 else "failed",
                             "exit %s" % installed["exitCode"])
            if installed["exitCode"] != 0 and not params.get("continueOnError"):
                return finish({"ok": False, "stage": "setup",
                               "results": results, "artifacts": []})
        for i, step in enumerate(params.get("steps") or []):
            # Emergency stop during an earlier step (even with
            # continueOnError) must not start the next step.
            self.processes.check_generation(generation)
            name = step.get("name") or ("step-%d" % (i + 1))
            self.progress_cb(cid, name, "running", "")
            res = self.run_argv(profile, step.get("argv") or [],
                                cwd=step.get("cwd") or params.get("cwd"),
                                env=step.get("env"),
                                timeout=step.get("timeout") or 600)
            results.append({"step": name, **res})
            self.progress_cb(cid, name,
                             "done" if res["exitCode"] == 0 else "failed",
                             (res["stdout"] or res["stderr"])[-500:])
            if res["exitCode"] != 0 and not params.get("continueOnError"):
                return finish({"ok": False, "stage": name,
                               "results": results,
                               "artifacts": self.collect_artifacts(params)})
        return finish({"ok": True, "results": results,
                       "artifacts": self.collect_artifacts(params),
                       "environment": self.environment_fingerprint()})

    def collect_artifacts(self, params):
        artifacts = []
        base = params.get("cwd") or (self.fences[0] if self.fences else ".")
        for pattern in params.get("artifacts") or []:
            for path in sorted(globmod.glob(os.path.join(base, pattern))):
                if not self.in_fence(path) or not os.path.isfile(path):
                    continue
                size = os.path.getsize(path)
                with open(path, "rb") as fh:
                    data = fh.read(MAX_ARTIFACT + 1)
                artifacts.append({
                    "path": os.path.relpath(path, base), "bytes": size,
                    "sha256": hashlib.sha256(data[:MAX_ARTIFACT]).hexdigest(),
                    "truncated": size > MAX_ARTIFACT,
                    "base64": base64.b64encode(data[:MAX_ARTIFACT]).decode(),
                })
        return artifacts

    def cmd_file(self, params, _cid=None):
        action = params.get("action") or "stat"
        path = self.require_fence(params.get("path") or "")
        if action == "stat":
            return {"path": path, "exists": os.path.exists(path),
                    "isDir": os.path.isdir(path),
                    "bytes": os.path.getsize(path) if os.path.isfile(path) else None}
        if action == "list":
            return {"path": path, "entries": sorted(os.listdir(path))[:500]}
        if action == "read":
            with open(path, "rb") as fh:
                data = fh.read(MAX_ARTIFACT + 1)
            return {"path": path, "bytes": len(data),
                    "sha256": hashlib.sha256(data[:MAX_ARTIFACT]).hexdigest(),
                    "truncated": len(data) > MAX_ARTIFACT,
                    "base64": base64.b64encode(data[:MAX_ARTIFACT]).decode()}
        if action == "write":
            data = base64.b64decode(params.get("base64") or "")
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
            return {"path": path, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()}
        raise ValueError("unknown file action: " + action)

    # -- isolated A/B browser profiles (companion_profile) ----------------
    def _browser_profile_config(self):
        nested = self.config.get("browserProfiles")
        return nested if isinstance(nested, dict) else {}

    def _profile_dir(self, profile):
        cfg = self._browser_profile_config()
        root = cfg.get("root") or self.config.get("profileRoot")
        if not root:
            if not self.fences:
                raise ValueError(
                    "no fences configured - browser profiles need a "
                    "work folder")
            root = os.path.join(self.fences[0], "browser-profiles")
        # The root must live inside a fence even when configured, so a
        # config typo cannot scatter browser state across the disk.
        return os.path.join(self.require_fence(root), profile)

    def _configured_extension_path(self):
        cfg = self._browser_profile_config()
        path = (cfg.get("extensionPath")
                or self.config.get("extensionPath")
                or self.config.get("inspectoExtensionPath"))
        if not path:
            return None
        # Config-only on purpose: a wire caller must not be able to
        # point the browser at arbitrary extension code.
        if not os.path.isdir(path):
            raise ValueError(
                "configured extensionPath is not a directory: " + str(path))
        return os.path.realpath(path)

    def find_browser(self, params=None):
        """Resolve a Chromium-family browser or raise honestly.
        params.browser picks a family (edge/chrome/chromium) only;
        an explicit path comes from local config, never the wire."""
        params = params or {}
        cfg = self._browser_profile_config()
        family = str(params.get("browser") or cfg.get("browser")
                     or "").strip().lower() or None
        if family and family not in ("edge", "chrome", "chromium"):
            raise ValueError("unknown browser family: " + family
                             + " (use edge, chrome, or chromium)")
        configured = cfg.get("browserPath") \
            or self.config.get("browserPath")
        if configured and not params.get("browser"):
            if os.sep in str(configured) or "/" in str(configured):
                if os.path.isfile(configured):
                    return os.path.realpath(configured)
                raise ValueError("configured browser not found: "
                                 + str(configured))
            found = shutil.which(str(configured))
            if found:
                return found
            raise ValueError("configured browser not on PATH: "
                             + str(configured))
        tried = []
        for _fam, candidate in browser_candidate_paths(family):
            tried.append(candidate)
            if os.sep in candidate or "/" in candidate:
                if os.path.isfile(candidate):
                    return candidate
            else:
                found = shutil.which(candidate)
                if found:
                    return found
        raise ValueError(
            "no Chromium/Edge browser found (tried: %s); set "
            "browserProfiles.browserPath in the Wand config"
            % ", ".join(tried[:8]))

    def _profile_status(self, profile):
        user_data_dir = self._profile_dir(profile)
        with self._profile_lock:
            record = self._browser_profiles.get(profile)
        running = bool(record and record["process"].poll() is None)
        return {"profile": profile, "userDataDir": user_data_dir,
                "exists": os.path.isdir(user_data_dir),
                "running": running, "tracked": bool(record),
                "pid": record["process"].pid if running else None,
                "startedAt": record.get("startedAt") if record else None,
                "browser": record.get("browser") if record else None}

    def cmd_profile(self, params, _cid=None):
        """companion_profile: launch/list/status/stop isolated A/B
        browser profiles, each with its own --user-data-dir under the
        work folder so A and B never share cookies or storage."""
        action = str(params.get("action") or "status").lower()
        action = {"start": "launch", "open": "launch",
                  "ls": "list"}.get(action, action)
        if action == "list" or (action == "status"
                                and not (params.get("profile")
                                         or params.get("name"))):
            try:
                browser, browser_error = self.find_browser(params), None
            except ValueError as exc:
                browser, browser_error = None, str(exc)
            return {"action": "list", "browser": browser,
                    "browserFound": bool(browser),
                    "browserError": browser_error,
                    "profiles": [self._profile_status(p)
                                 for p in BROWSER_PROFILE_NAMES]}
        profile = normalize_browser_profile(
            params.get("profile") or params.get("name"))
        if not profile:
            raise ValueError("companion_profile requires profile "
                             "'a'/'b' (or 'profile-a'/'profile-b')")
        if action == "status":
            return {"action": "status", **self._profile_status(profile)}
        if action == "stop":
            with self._profile_lock:
                record = self._browser_profiles.get(profile)
            if not record or record["process"].poll() is not None:
                return {"action": "stop", "profile": profile,
                        "stopped": False, "running": False,
                        "reason": "no tracked running browser for "
                                  "this profile (Wand only stops "
                                  "browsers it launched)"}
            proc = record["process"]
            terminate_process_tree(proc, grace_sec=5)
            self.processes.unregister(record.get("registryEntry"))
            with self._profile_lock:
                self._browser_profiles.pop(profile, None)
            self.audit({"ts": time.time(), "kind": "browser_profile",
                        "action": "stop", "profile": profile,
                        "exitCode": proc.returncode})
            return {"action": "stop", "profile": profile,
                    "stopped": True, "running": False,
                    "pid": proc.pid, "exitCode": proc.returncode}
        if action != "launch":
            raise ValueError("unknown profile action: " + action)
        url = str(params.get("url") or params.get("startUrl")
                  or "about:blank")
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https", "about") \
                or parsed.username or parsed.password \
                or (parsed.scheme in ("http", "https")
                    and not parsed.hostname):
            raise ValueError("profile url must be http(s) without "
                             "embedded credentials, or about:blank")
        user_data_dir = self._profile_dir(profile)
        try:
            browser = self.find_browser(params)
            extension = self._configured_extension_path()
        except ValueError as exc:
            if params.get("dryRun"):
                return {"action": "launch", "dryRun": True,
                        "ok": False, "launched": False,
                        "profile": profile,
                        "userDataDir": user_data_dir,
                        "browser": None, "argv": None,
                        "error": str(exc)}
            raise
        argv = [browser, "--user-data-dir=" + user_data_dir,
                "--no-first-run", "--no-default-browser-check"]
        if extension:
            argv += ["--load-extension=" + extension,
                     "--disable-extensions-except=" + extension]
        argv.append(url)
        plan = {"action": "launch", "profile": profile,
                "userDataDir": user_data_dir, "browser": browser,
                "extensionLoaded": bool(extension), "argv": argv,
                "url": url, "killSwitched": self.kill_switched()}
        if params.get("dryRun"):
            return {**plan, "dryRun": True, "ok": True,
                    "launched": False}
        status = self._profile_status(profile)
        if status["running"]:
            return {**plan, "ok": True, "launched": False,
                    "alreadyRunning": True, "pid": status["pid"]}
        os.makedirs(user_data_dir, exist_ok=True)
        try:
            # Registered, so Emergency stop terminates the browser
            # tree too (tracked_popen adds the process-group flags).
            proc, entry = tracked_popen(
                argv, registry=self.processes, kind="browser",
                label=profile, hidden=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=self.fences[0] if self.fences else None)
        except OSError as exc:
            raise ValueError("browser launch failed: %s" % exc)
        with self._profile_lock:
            self._browser_profiles[profile] = {
                "process": proc, "startedAt": time.time(),
                "browser": browser, "registryEntry": entry}
        self.audit({"ts": time.time(), "kind": "browser_profile",
                    "action": "launch", "profile": profile,
                    "pid": proc.pid, "exitCode": None})
        return {**plan, "ok": True, "launched": True,
                "alreadyRunning": False, "pid": proc.pid}

    # -- download handoff verify (companion_download) ---------------------
    def cmd_download(self, params, _cid=None):
        """companion_download: stream-hash a fenced file (whole file,
        unlike companion_file's 2 MB inline cap) and verify it against
        an expected sha256/byte count. Returns a receipt; optionally
        writes that receipt as JSON to params.receiptPath (fenced)."""
        action = str(params.get("action") or "verify").lower()
        if action not in ("verify", "hash", "receipt"):
            raise ValueError("unknown download action: " + action)
        path = self.require_fence(params.get("path") or "")
        expected = (params.get("expectedSha256")
                    or params.get("sha256")
                    or params.get("expectedHash"))
        if expected is not None:
            expected = str(expected).strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", expected):
                raise ValueError("expectedSha256 must be 64 hex chars")
        expected_bytes = params.get("expectedBytes")
        if expected_bytes is not None:
            try:
                expected_bytes = int(expected_bytes)
            except (TypeError, ValueError):
                raise ValueError("expectedBytes must be an integer")
            if expected_bytes < 0:
                raise ValueError("expectedBytes must be >= 0")
        checked_at = time.time()
        if not os.path.isfile(path):
            receipt = {"ok": False, "verified": False, "match": False,
                       "exists": os.path.exists(path), "path": path,
                       "bytes": None, "sha256": None,
                       "expectedSha256": expected,
                       "expectedBytes": expected_bytes,
                       "checkedAt": checked_at,
                       "error": "file not found" if not os.path.exists(path)
                       else "path is not a regular file"}
            self.audit({"ts": checked_at, "kind": "download_verify",
                        "match": False, "exitCode": 1})
            return {"action": "verify", **receipt, "receipt": receipt}
        digest = hashlib.sha256()
        total = 0
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
        sha256 = digest.hexdigest()
        checks = []
        if expected is not None:
            checks.append(sha256 == expected)
        if expected_bytes is not None:
            checks.append(total == expected_bytes)
        match = all(checks) if checks else None
        receipt = {"ok": bool(match) if checks else True,
                   "verified": bool(checks) and bool(match),
                   "match": match, "exists": True, "path": path,
                   "bytes": total, "sha256": sha256,
                   "expectedSha256": expected,
                   "expectedBytes": expected_bytes,
                   "checkedAt": checked_at,
                   "note": None if checks else
                   "hash recorded; no expected hash/bytes supplied, "
                   "so nothing was verified against"}
        result = {"action": "verify", **receipt, "receipt": receipt}
        receipt_path = params.get("receiptPath")
        if receipt_path:
            target = self.require_fence(receipt_path)
            if target == path:
                raise ValueError("receiptPath must differ from the "
                                 "download path")
            parent = os.path.dirname(target)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(target, "w", encoding="utf-8") as fh:
                json.dump(receipt, fh, indent=2)
            result["receiptPath"] = target
        self.audit({"ts": checked_at, "kind": "download_verify",
                    "bytes": total, "sha256": sha256,
                    "match": match, "exitCode": 0 if receipt["ok"] else 1})
        return result

    # -- SMS OTP helper (companion_otp_sms) -------------------------------
    def _sms_otp_url(self):
        nested = self.config.get("smsOtp")
        url = None
        if isinstance(nested, dict):
            url = nested.get("url")
        url = url or self.config.get("smsOtpUrl") \
            or self.config.get("otpSmsUrl") \
            or self.config.get("telnyxOtpUrl")
        if not url or not str(url).strip():
            return None
        url = str(url).strip()
        parsed = urllib.parse.urlparse(url)
        # Never echo the URL in errors/results/logs: it may carry a
        # query secret even though the contract is "URL only".
        if parsed.scheme not in ("http", "https") or not parsed.hostname \
                or parsed.username or parsed.password:
            raise ValueError("configured smsOtp url is invalid "
                             "(http(s) URL without credentials required)")
        return url

    def otp_sms_configured(self):
        try:
            return bool(self._sms_otp_url())
        except ValueError:
            return False

    def _fetch_otp_message(self, url, timeout=10):
        req = urllib.request.Request(
            url, headers={"Accept": "application/json",
                          "User-Agent": "Inspecto-Wand/" + VERSION})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(65536).decode("utf-8", "replace")
        try:
            return normalize_otp_payload(json.loads(raw))
        except ValueError:
            return normalize_otp_payload(raw)

    def cmd_otp_sms(self, params, _cid=None):
        """companion_otp_sms: poll the owner-configured Telnyx-style
        /latest endpoint (config smsOtp.url only - a wire caller can
        neither choose the URL nor read message text). status = one
        fetch; wait = poll for a fresh message (newer than
        params.since, or newer/different than the first fetch when no
        since is given). Returns fresh + received_at + codeLength;
        the code itself only for a FRESH code when params.reveal is
        JSON true. The code and URL are never logged or audited."""
        action = str(params.get("action") or "status").lower()
        if action not in ("status", "wait"):
            raise ValueError("unknown otp_sms action: " + action)
        url = self._sms_otp_url()
        if not url:
            # Config-state answer.
            raise ValueError("SMS OTP endpoint not configured "
                             "(set smsOtp.url in the Wand config)")
        since_raw = params.get("since", params.get(
            "sinceEpoch", params.get("afterEpoch")))
        since = parse_received_at(since_raw) \
            if since_raw is not None else None
        if since_raw is not None and since is None:
            raise ValueError("params.since must be epoch seconds or "
                             "an ISO-8601 timestamp")
        reveal = params.get("reveal") is True
        try:
            timeout_sec = float(params.get("timeoutSec") or 60)
        except (TypeError, ValueError):
            raise ValueError("timeoutSec must be a number")
        timeout_sec = max(1.0, min(timeout_sec, 120.0))
        try:
            poll_sec = float(params.get("pollIntervalSec") or 5)
        except (TypeError, ValueError):
            raise ValueError("pollIntervalSec must be a number")
        poll_sec = max(0.1, min(poll_sec, 30.0))
        try:
            max_age = float(params.get("maxAgeSec") or 300)
        except (TypeError, ValueError):
            raise ValueError("maxAgeSec must be a number")
        max_age = max(10.0, min(max_age, 3600.0))
        host = urllib.parse.urlparse(url).hostname or ""
        transport_warning = None
        if url.lower().startswith("http://") and host not in (
                "localhost", "127.0.0.1", "::1"):
            transport_warning = ("OTP endpoint is plain http on a "
                                 "non-loopback host")
        started = time.time()
        deadline = started + (timeout_sec if action == "wait" else 0)
        polls = 0
        baseline = None
        last = {"text": "", "receivedAt": None}
        last_error = None
        fresh = False
        code = None
        generation = self.processes.current_generation()
        while True:
            # Emergency stop ends the wait instead of polling on.
            self.processes.check_generation(generation)
            polls += 1
            try:
                last = self._fetch_otp_message(
                    url, timeout=max(1.0, min(
                        10.0, deadline - time.time() + poll_sec)))
                last_error = None
            except urllib.error.HTTPError as exc:
                last_error = "OTP endpoint fetch failed: HTTP %s" \
                    % exc.code
            except Exception:
                last_error = "OTP endpoint fetch failed (unreachable)"
            code = extract_otp_code(last.get("text")) \
                if last_error is None else None
            received = last.get("receivedAt")
            first_fetch = False
            if action == "wait" and since is None \
                    and baseline is None and last_error is None:
                # Whatever is already in the inbox when waiting starts
                # is the baseline, code or not: only a later, different
                # message counts as fresh.
                baseline = (received, hashlib.sha256(
                    last["text"].encode()).hexdigest())
                first_fetch = True
            if code and last_error is None:
                if since is not None:
                    fresh = received is not None and received > since
                elif action == "wait":
                    if first_fetch:
                        fresh = False
                    else:
                        changed = received != baseline[0] or \
                            hashlib.sha256(
                                last["text"].encode()).hexdigest() \
                            != baseline[1]
                        fresh = changed and (
                            received is None or baseline[0] is None
                            or received >= baseline[0])
                else:
                    fresh = received is not None and \
                        -60 <= time.time() - received <= max_age
            else:
                fresh = False
            if fresh or action == "status" or time.time() >= deadline:
                break
            time.sleep(min(poll_sec, max(0.0, deadline - time.time())))
        timed_out = action == "wait" and not fresh
        result = {"action": action, "ok": bool(fresh),
                  "fresh": bool(fresh), "timedOut": timed_out,
                  "received_at": last.get("receivedAt"),
                  "receivedAt": last.get("receivedAt"),
                  "codeLength": len(code) if code else None,
                  "polls": polls,
                  "waitedSec": round(time.time() - started, 3),
                  "source": "sms-otp-endpoint",
                  "transportWarning": transport_warning,
                  "error": last_error if not fresh else None,
                  "note": None if fresh else (
                      "no fresh SMS code yet" if code else
                      "no verification code in the latest message")}
        if reveal and fresh and code:
            result["code"] = code
        self.audit({"ts": time.time(), "kind": "otp_sms",
                    "action": action, "fresh": bool(fresh),
                    "codeLength": result["codeLength"],
                    "exitCode": 0 if fresh else 1})
        return result

    def lab_plan(self, params):
        """Build the command plan for a lab recipe. Pure function so the
        plan is testable on any OS; execution happens in cmd_lab."""
        provider = params.get("provider") or "docker"
        name = params.get("name") or "inspecto-lab"
        action = params.get("action") or "status"
        ports = params.get("ports") or []
        if provider == "docker":
            if action == "up":
                argv = ["docker", "run", "-d", "--name", name]
                for p in ports:
                    argv += ["-p", "%s:%s" % (p, p)]
                argv.append(params.get("image") or "alpine:latest")
                return [argv]
            if action == "down":
                return [["docker", "rm", "-f", name]]
            if action == "reset":
                return [["docker", "rm", "-f", name]] + self.lab_plan(
                    {**params, "action": "up"})
            return [["docker", "ps", "-a", "--filter", "name=" + name]]
        if provider == "hyperv":
            vm = params.get("image") or name
            if action == "up":
                return [["powershell", "-Command", "Start-VM -Name '%s'" % vm]]
            if action == "down":
                return [["powershell", "-Command", "Stop-VM -Name '%s' -Force" % vm]]
            if action == "reset":
                return [["powershell", "-Command",
                         "Restore-VMSnapshot -VMName '%s' -Name '%s' -Confirm:$false"
                         % (vm, params.get("snapshot") or "clean")]]
            return [["powershell", "-Command", "Get-VM -Name '%s'" % vm]]
        if provider == "virtualbox":
            vm = params.get("image") or name
            if action == "up":
                return [["VBoxManage", "startvm", vm, "--type", "headless"]]
            if action == "down":
                return [["VBoxManage", "controlvm", vm, "poweroff"]]
            if action == "reset":
                return [["VBoxManage", "snapshot", vm, "restore",
                         params.get("snapshot") or "clean"]]
            return [["VBoxManage", "showvminfo", vm, "--machinereadable"]]
        if provider == "process":
            if action == "up":
                return [params.get("argv") or []]
            return []
        raise ValueError("unknown lab provider: " + provider)

    def cmd_lab(self, params, cid=None):
        plan = self.lab_plan(params)
        if params.get("dryRun"):
            return {"dryRun": True, "provider": params.get("provider"),
                    "action": params.get("action"), "plan": plan}
        results = []
        for argv in plan:
            self.progress_cb(cid, "lab:%s" % params.get("action"),
                             "running", " ".join(argv[:3]))
            results.append(self.run_argv(params.get("profile") or "lab",
                                         argv, timeout=params.get("timeout") or 300))
        return {"provider": params.get("provider"),
                "action": params.get("action"), "results": results}

    def environment_fingerprint(self):
        return {"os": platform.system(), "release": platform.release(),
                "machine": platform.machine(),
                "python": platform.python_version(),
                "hostname": platform.node()}


    def _proxy_status_quick(self):
        try:
            return self.gateway_manager().status(exit_ip=False)
        except Exception:
            return {"running": False, "healthy": False,
                    "mode": "direct"}

    def cmd_sysinfo(self, _params=None, _cid=None):
        tools = {t: bool(shutil.which(t)) for t in
                 ("docker", "git", "python", "python3", "node", "npm",
                  "wsl", "VBoxManage", "powershell", "winget", "choco")}
        disk = None
        if self.fences:
            try:
                usage = shutil.disk_usage(self.fences[0])
                disk = {"total": usage.total, "free": usage.free}
            except OSError:
                pass
        return {"version": VERSION, "name": "Inspecto Wand",
                **self.environment_fingerprint(),
                "tools": tools, "disk": disk,
                "fences": self.fences,
                "profiles": sorted(self.profiles.keys()),
                "browserProfiles": list(BROWSER_PROFILE_NAMES),
                "downloadVerify": True,
                "otpSmsConfigured": self.otp_sms_configured(),
                "ownerIdleSeconds": owner_idle_seconds(),
                "activeProcesses": self.processes.active_count(),
                "proxy": self._proxy_status_quick(),
                "locked": False, "killSwitched": False}


    # -- Inspecto Wand tool manager + red-team runs ---------------------
    def _run_fixed(self, argv, timeout=60, cwd=None, read_only=False,
                   stdin_text=None):
        """Run a fixed internal argv (version probes, tool runs).
        Fence cwd applies; argv templates come from TOOL_PROFILES,
        never from the wire. read_only=True marks fixed version
        probes (no target traffic) for the process kind label.
        Emergency stop reaches these processes through the
        registry either way."""
        workdir = cwd or (self.fences[0] if self.fences else None)
        started = time.time()
        try:
            proc = run_tracked(executable_argv(argv),
                               registry=self.processes,
                               kind="probe" if read_only else "tool",
                               label=str(argv[0]), cwd=workdir,
                               timeout=timeout,
                               input=stdin_text)
            return {"exitCode": proc.returncode, "timedOut": False,
                    "stdout": proc.stdout[:MAX_OUTPUT],
                    "stderr": proc.stderr[:MAX_OUTPUT],
                    "durationSec": round(time.time() - started, 3)}
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            err = exc.stderr or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            return {"exitCode": None, "timedOut": True,
                    "stdout": out[:MAX_OUTPUT],
                    "stderr": err[:MAX_OUTPUT],
                    "durationSec": round(time.time() - started, 3)}
        except FileNotFoundError:
            return {"exitCode": None, "timedOut": False, "stdout": "",
                    "stderr": "executable not found: " + argv[0],
                    "durationSec": round(time.time() - started, 3)}

    def tool_detect(self, name):
        """A tool counts as installed only when its binary is found
        AND its version probe actually runs. Candidates come from
        resolve_tool_candidates (go/bin, PATH, WinGet Links, Python
        Scripts, then recursive WinGet Packages / Wand tools) and
        are probed in order, so a broken shim or a GUI-only alias
        never reads as ready and the real CLI deeper in Packages
        still wins. cmd_tools run uses this same verified path."""
        profile = TOOL_PROFILES[name]
        refresh_process_path()
        candidates = resolve_tool_candidates(name)
        # An empty flat result already walked Packages recursively.
        searched_recursive = not candidates
        path, version, probe_code, text = None, None, None, ""
        probed = []
        while True:
            for cand in candidates:
                if cand in probed:
                    continue
                probed.append(cand)
                argv = tool_probe_argv(profile, cand)
                # Version probe only: read-only, no target traffic.
                probe = self._run_fixed(argv, timeout=20,
                                        read_only=True)
                cand_code = probe["exitCode"]
                cand_text = re.sub(
                    r"\x1b\[[0-9;]*m|\[[0-9;]*m", "",
                    (probe["stdout"] or "") + "\n"
                    + (probe["stderr"] or ""))
                if path is None:
                    path, probe_code, text = cand, cand_code, cand_text
                if probe_ok(profile, cand_code, cand_text):
                    path, probe_code, text = cand, cand_code, cand_text
                    lines = [ln.strip(" \t_")
                             for ln in text.splitlines()
                             if ln.strip(" \t_")
                             and "unsupported java version"
                             not in ln.lower()
                             and not ln.lower().startswith(
                                 ("warning: java_home",
                                  "traceback"))]
                    version = next(
                        (ln[:120] for ln in lines
                         if re.search(r"v?\d+\.\d+", ln)),
                        ("Ghidra analyzeHeadless"
                         if name == "ghidra" else
                         lines[0][:120] if lines else None))
                    break
            else:
                # No flat candidate verified: fall through a broken
                # Links shim to the recursive Packages search once.
                if not searched_recursive:
                    searched_recursive = True
                    deeper = resolve_tool_candidates(
                        name, include_recursive=True)
                    if any(c not in probed for c in deeper):
                        candidates = deeper
                        continue
            break
        verified = bool(path) and probe_ok(profile, probe_code, text if path else "")
        extra = pdcp_key_status() if name == "asnmap" else {}
        return {"tool": name, "installed": verified, "verified": verified,
                **extra,
                "killSwitched": self.kill_switched(),
                "found": bool(path), "path": path,
                "version": version if verified else None,
                "probeExitCode": probe_code,
                "installers": profile_installers(profile),
                "category": profile.get("category"),
                "note": profile.get("note"),
                "noteOnly": bool(profile.get("noteOnly")),
                "rateMax": profile["rateMax"],
                "rateDefault": profile["rateDefault"]}

    def scope_check(self, params, targets):
        """Warn-and-log scope fence. Returns warning strings; raises
        only in explicit strict mode. Empty scope allows everything."""
        params = params or {}
        scope = params.get("scope") or []
        mode = params.get("scopeMode") or self.config.get(
            "scopeMode") or "permissive"
        warnings = []
        if scope:
            for target in targets or []:
                if target and not scope_allows(scope, target):
                    warnings.append(
                        "scope warning: target outside provided scope "
                        "list: %s (permissive mode, running anyway; "
                        "set scopeMode strict to block)" % target)
        scope_config = params.get("scopeConfig")
        if scope_config and isinstance(scope_config.get("rules"), list):
            for target in targets or []:
                if not target:
                    continue
                match = match_scope_config(scope_config, target)
                if match["warning"]:
                    warnings.append(match["warning"])
        if warnings:
            self.audit({"kind": "scope_warning", "mode": mode,
                        "warnings": warnings})
            if mode == "strict":
                raise ValueError(
                    "scope fence refused target(s) outside allowlist "
                    "(strict mode): " + "; ".join(warnings))
        return warnings

    def cmd_tools(self, params, cid=None):
        action = params.get("action") or "list"
        if action == "list":
            # Read-only inventory.
            return {"action": action,
                    "killSwitched": self.kill_switched(),
                    "tools": [self.tool_detect(n) for n in TOOL_PROFILES]}
        if action in ("update_check", "update"):
            _wi = _wand_install()
            run_tool_update = _wi.run_tool_update
            update_state_path = _wi.update_state_path
            cfg_dir = self.config.get("_configDir") \
                or os.path.expanduser("~")
            state = run_tool_update(
                auto_update=(action == "update"),
                names=params.get("tools") or None,
                state_path=update_state_path(
                    os.path.join(cfg_dir, "companion.json")))
            self.audit({"ts": time.time(), "kind": "tool_update",
                        "exitCode": 1 if state["failed"] else 0,
                        "summary": state["summary"]})
            return {"action": action,
                    "killSwitched": self.kill_switched(), **state}
        name = params.get("tool")
        if name not in TOOL_PROFILES:
            raise ValueError("unknown tool %r (known: %s)"
                             % (name, ", ".join(sorted(TOOL_PROFILES))))
        profile = TOOL_PROFILES[name]
        if action == "detect":
            return {"action": action,
                    "killSwitched": self.kill_switched(),
                    **self.tool_detect(name)}
        if action == "install":
            before = self.tool_detect(name)
            if before["installed"]:
                return {"action": action, "tool": name, "skipped": True,
                        "reason": "already installed and verified",
                        **before}
            # Detect above is read-only; installing is not.
            refresh_process_path()
            if profile.get("needsJavaMajor"):
                def _jdk_runner(argv, timeout=900, on_line=None):
                    res = self._run_fixed(argv, timeout=timeout)
                    return res["exitCode"], (
                        (res["stdout"] or "") + "\n"
                        + (res["stderr"] or "")).strip()
                _wand_install().ensure_jdk(
                    profile["needsJavaMajor"], runner=_jdk_runner,
                    log=lambda tool, msg: self.progress_cb(
                        cid, "install:jdk", "running", msg))
                refresh_process_path()
                # Existing binary may verify now that the right JDK
                # is pinned - never redownload 512 MB to learn that.
                before = self.tool_detect(name)
                if before["installed"]:
                    return {"action": action, "tool": name,
                            "skipped": True,
                            "reason": "already installed and "
                                      "verified after JDK setup",
                            **before}
            requested = params.get("installer")
            bootstrap = []
            attempts = []
            # Official prebuilt archive first when the profile has
            # one (ghidra/radare2/apktool/wabt/floss/jadx/yara):
            # winget/choco/pip routes for those were the 2026-12-14
            # failures. Package recipes stay as ordered fallbacks,
            # each verified by a real probe before success is
            # claimed. An explicit installer param pins one route.
            routes = []
            if requested == "prebuilt" or \
                    (not requested and profile.get("prebuilt")):
                routes.append("prebuilt")
            if requested and requested != "prebuilt":
                package_routes = [requested] \
                    if requested in profile["install"] else []
            else:
                package_routes = [cand for cand in INSTALLER_ORDER
                                  if cand in profile["install"]]
            if "go" in package_routes and not shutil.which("go") \
                    and requested in (None, "go"):
                # Go recipe and no Go: bootstrap it (winget, then
                # choco), refreshing PATH from the registry after
                # each attempt so the same session can use it.
                for manager, argv in GO_BOOTSTRAP_RECIPES:
                    if not shutil.which(manager):
                        bootstrap.append({"manager": manager,
                                          "skipped": "not on PATH"})
                        continue
                    self.progress_cb(cid, "install:go", "running",
                                     manager)
                    boot = self._run_fixed(
                        argv, timeout=params.get("timeout") or 900)
                    refresh_process_path()
                    bootstrap.append({
                        "manager": manager,
                        "exitCode": boot["exitCode"],
                        "goFound": bool(shutil.which("go")),
                        "stderrTail": boot["stderr"][-300:]})
                    if shutil.which("go"):
                        break
            routes += [cand for cand in package_routes
                       if installer_available(cand)]
            if not routes:
                raise ValueError(
                    "no usable installer for %s (recipes: %s; "
                    "bootstrap attempts: %s)%s"
                    % (name,
                       ", ".join(profile_installers(profile))
                       or "none - detect-only",
                       json.dumps(bootstrap) if bootstrap
                       else "none - install winget, choco, "
                            "python/pip or Go first",
                       ("; " + profile["note"])
                       if profile.get("note") else ""))
            installer, result, after = None, None, before
            generation = self.processes.current_generation()
            for route in routes:
                # No fallback route after Emergency stop (the
                # prebuilt route downloads without a subprocess,
                # so the spawn check alone would miss it).
                self.processes.check_generation(generation)
                installer = route
                self.progress_cb(cid, "install:%s" % name, "running",
                                 route)
                if route == "prebuilt":
                    ok, info = _wand_install().install_prebuilt(
                        name,
                        log=lambda m: self.progress_cb(
                            cid, "install:%s" % name, "running", m))
                    argv = ["prebuilt",
                            profile["prebuilt"]["repo"]]
                    result = {"exitCode": 0 if ok else None,
                              "timedOut": False,
                              "stdout": info if ok else "",
                              "stderr": "" if ok else info,
                              "durationSec": 0}
                elif route == "pip" and profile.get("pipReplace"):
                    def _pip_runner(argv, timeout=900,
                                    on_line=None):
                        res = self._run_fixed(argv, timeout=timeout)
                        return res["exitCode"], (
                            (res["stdout"] or "") + "\n"
                            + (res["stderr"] or "")).strip()
                    ok, info = _wand_install().install_pip_replacement(
                        name, runner=_pip_runner,
                        log=lambda m: self.progress_cb(
                            cid, "install:%s" % name, "running", m))
                    argv = profile["install"][route]
                    result = {"exitCode": 0 if ok else None,
                              "timedOut": False,
                              "stdout": info if ok else "",
                              "stderr": "" if ok else info,
                              "durationSec": 0}
                else:
                    argv = profile["install"][route]
                    # Installs go through the setup allowlist
                    # profile when configured; fixed recipe argv
                    # either way.
                    if self.allowed("setup", argv):
                        result = self.run_argv(
                            "setup", argv,
                            timeout=params.get("timeout") or 900)
                    else:
                        result = self._run_fixed(
                            argv,
                            timeout=params.get("timeout") or 900)
                refresh_process_path()
                after = self.tool_detect(name)
                self.audit({
                    "ts": time.time(), "tool": name,
                    "action": "install", "installer": route,
                    "argvSha256": hashlib.sha256(
                        json.dumps(argv).encode()).hexdigest(),
                    "exitCode": result["exitCode"],
                    "installed": after["installed"]})
                if after["installed"]:
                    break
                if after["found"]:
                    attempts.append(
                        "%s: binary found at %s but its version "
                        "probe exited %s"
                        % (route, after["path"],
                           after["probeExitCode"]))
                else:
                    checked = go_bin_dirs() + winget_link_dirs() \
                        + winget_package_dirs() \
                        + python_scripts_dirs()
                    attempts.append(
                        "%s: installer exited %s but %s is still "
                        "not on PATH after a registry refresh "
                        "(checked: %s)%s"
                        % (route, result["exitCode"],
                           profile["binary"], ", ".join(checked),
                           (": " + (result.get("stderr")
                                    or result.get("stdout") or ""))
                           if (result.get("stderr")
                               or result.get("stdout")) else ""))
            detail = " | ".join(attempts) if attempts else None
            return {"action": action, "tool": name,
                    "installer": installer, "install": result,
                    "bootstrap": bootstrap, "detail": detail, **after}
        if action == "run":
            scope = params.get("scope") or []
            targets = params.get("targets") or (
                [params["target"]] if params.get("target") else [])
            if not targets:
                raise ValueError("params.targets is required")
            scope_warnings = self.scope_check(params, targets)
            if name in ("ffuf", "dalfox") and len(targets) > 1:
                raise ValueError(name + " runs one target per run")
            if profile.get("category") == "re" and len(targets) > 1:
                raise ValueError(name + " runs one file per run")
            if name == "ffuf" and not params.get("wordlist"):
                raise ValueError("ffuf requires params.wordlist "
                                 "(path inside the fence)")
            if name == "yara" and not params.get("rules"):
                raise ValueError("yara requires params.rules "
                                 "(rules file/dir inside the fence)")
            rate = int(params.get("ratePerSec") or profile["rateDefault"])
            rate = max(1, min(rate, profile["rateMax"]))
            argv = profile["argv"](targets, rate)
            if name == "ffuf":
                wordlist = self.require_fence(params["wordlist"])
                argv = argv + ["-w", wordlist]
            if name == "yara":
                # yara [options] RULES TARGET
                rules = self.require_fence(params["rules"])
                argv = argv[:2] + [rules] + argv[2:]
            if name == "capa":
                rules = params.get("rules")
                if rules:
                    rules = self.require_fence(rules)
                else:
                    for cand in (
                            os.path.join(os.path.expanduser("~"),
                                         ".inspecto-wand", "tools",
                                         "capa-rules"),
                            os.path.join(self.fences[0], "capa-rules")
                            if self.fences else ""):
                        if cand and os.path.isdir(cand) \
                                and os.listdir(cand):
                            rules = cand
                            break
                    if not rules:
                        rules = ensure_capa_rules()
                if rules:
                    argv = argv[:2] + ["-r", rules] + argv[2:]
                sigs = ensure_capa_sigs()
                if sigs:
                    argv = argv[:2] + ["--signatures", sigs] \
                        + argv[2:]
            if name == "dalfox" and params.get("quick", True):
                payload_path = os.path.join(
                    self.fences[0], ".inspecto-dalfox-payloads.txt")
                with open(payload_path, "w", encoding="utf-8") as fh:
                    fh.write("\n".join([
                        "<script>alert(1)</script>",
                        "\"><svg onload=alert(1)>",
                        "'><img src=x onerror=alert(1)>",
                        "javascript:alert(1)",
                        "<details open ontoggle=alert(1)>",
                        "<iframe srcdoc='<script>alert(1)</script>'>",
                    ]) + "\n")
                argv = argv + ["--custom-payload", payload_path,
                               "--only-custom-payload"]
            template_filter = {}
            if name == "nuclei":
                extra, template_filter = nuclei_template_args(params)
                argv = argv + extra
            elif any(params.get(k) for k in
                     ("templateTags", "templateSeverity",
                      "templateIds")):
                raise ValueError(
                    "templateTags/templateSeverity/templateIds are "
                    "nuclei-only params")
            for extra in params.get("extraArgs") or []:
                raise ValueError(
                    "extraArgs are not accepted; tool argv is a fixed "
                    "profile template (got %r)%s" % (
                        extra,
                        "; for nuclei template restriction use "
                        "params.templateTags / templateSeverity / "
                        "templateIds" if name == "nuclei" else ""))
            # Run the exact binary tool_detect verified (WinGet
            # Packages jadx.bat, Python Scripts binwalk.exe,
            # yara64.exe, Wand prebuilt tree...), never a bare name
            # PATH may not resolve in this session.
            detected = self.tool_detect(name)
            if detected["verified"] and detected["path"]:
                argv[0] = detected["path"]
            else:
                candidates = resolve_tool_candidates(name)
                if candidates:
                    argv[0] = candidates[0]
            argv = tool_run_argv(profile, argv)
            self.progress_cb(cid, "tool:%s" % name, "running",
                             ", ".join(targets)[:200])
            if profile.get("needsJavaMajor"):
                def _jdk_runner(argv2, timeout=900, on_line=None):
                    res = self._run_fixed(argv2, timeout=timeout)
                    return res["exitCode"], (
                        (res["stdout"] or "") + "\n"
                        + (res["stderr"] or "")).strip()
                _wand_install().ensure_jdk(
                    profile["needsJavaMajor"], runner=_jdk_runner,
                    log=lambda tool, msg: self.progress_cb(
                        cid, "tool:jdk", "running", msg))
                refresh_process_path()
            if name == "ghidra" and len(argv) > 1 \
                    and argv[1] == ".":
                # Ghidra 12.2 rejects project path "." outright
                # (live 2026-12-15); use the fence cwd absolute.
                argv[1] = self.fences[0] if self.fences \
                    else os.getcwd()
            stdin_text = None
            if name == "asnmap":
                if not refresh_pdcp_api_key():
                    status = pdcp_key_status()
                    return {"action": action, "tool": name,
                            "targets": targets, "exitCode": None,
                            "timedOut": False, "findingCount": 0,
                            "findings": [],
                            "error": status["pdcpOnboarding"],
                            **status}
                # stdin DEVNULL is an invalid handle under
                # pythonw on Windows; asnmap dies reading the
                # terminal even with -d given. Empty PIPE works.
                stdin_text = ""
            if name == "hakrawler":
                stdin_text = "\n".join(
                    t if "://" in t else "https://" + t
                    for t in targets) + "\n"
            run_timeout = params.get("timeout") or profile["timeout"]
            if profile.get("durationSec"):
                run_timeout = min(
                    int(run_timeout),
                    int(params.get("durationSec")
                        or profile["durationSec"]))
            result = self._run_fixed(
                argv, timeout=run_timeout, stdin_text=stdin_text)
            findings = parse_tool_output(name, result["stdout"])
            if name == "interactsh-client":
                payloads = re.findall(
                    r"\b[a-z0-9]{20,}\.(?:oast\.[a-z]+)\b",
                    (result["stdout"] or "") + "\n"
                    + (result["stderr"] or ""))
                findings = [{"tool": name, "payload": p}
                            for p in dict.fromkeys(payloads)]
                if findings and result["timedOut"]:
                    # Bounded session: payload allocated, listener
                    # intentionally stopped at durationSec.
                    result = {**result, "exitCode": 0,
                              "timedOut": False,
                              "boundedSession": True}
            argv_hash = hashlib.sha256(
                json.dumps(argv).encode()).hexdigest()
            self.audit({"ts": time.time(), "tool": name,
                        "action": "run", "targets": targets,
                        "scope": scope, "ratePerSec": rate,
                        "argvSha256": argv_hash,
                        "exitCode": result["exitCode"],
                        "findingCount": len(findings)})
            self._note_job_done()
            out = {"action": action, "tool": name, "targets": targets,
                   "killSwitched": self.kill_switched(),
                   "templateFilter": template_filter or None,
                   "scope": scope, "scopeWarnings": scope_warnings,
                   "ratePerSec": rate,
                   "argvSha256": argv_hash,
                   "exitCode": result["exitCode"],
                   "timedOut": result["timedOut"],
                   "durationSec": result["durationSec"],
                   "findingCount": len(findings),
                   "findings": findings[:500],
                   "stderrTail": result["stderr"][-1000:]}
            if params.get("artifactName"):
                base = self.fences[0] if self.fences else "."
                path = self.require_fence(
                    os.path.join(base, params["artifactName"]))
                blob = json.dumps(out, indent=2).encode()
                with open(path, "wb") as fh:
                    fh.write(blob)
                out["artifact"] = {
                    "path": path, "bytes": len(blob),
                    "sha256": hashlib.sha256(blob).hexdigest()}
            return out
        raise ValueError("companion_tools action must be list, detect, "
                         "install or run")


    # -- Room 7: recursive recon event-graph ---------------------------
    # Seeds are graph nodes; every module that watches a node's event
    # type may run on it once, and its findings become child nodes at
    # depth+1 that are themselves expanded (katana URL -> URL loops
    # are cut by a (tool, value) visited set). Two governors keep the
    # recursion honest:
    #   * event budget, priced by scope distance: expanding a node
    #     costs 1 + distance^2, so near-scope wandering burns budget
    #     quadratically faster than in-scope work (invention:
    #     distance-priced budget - a flat cap lets one sibling domain
    #     eat the whole run; pricing makes the graph spend where the
    #     scope actually is);
    #   * scope_distance pruning: children farther than
    #     maxScopeDistance (default 1 when a scope is declared, else
    #     3) are recorded as pruned, never expanded. Warn-and-log
    #     stays: pruning is budget protection, reported per node,
    #     and maxScopeDistance=3 re-opens everything.
    # A tool profile that keeps failing is auto-disabled: after
    # failureThreshold consecutive failures (exception, timeout, or
    # non-zero exit with zero findings) it is skipped for the rest of
    # the run AND persisted disabled for profileCooldownSec, so the
    # next run does not pay the same dead-tool tax. Success resets
    # the streak. params.resetDisabledProfiles clears the state.
    RECON_MODULES = {
        "subfinder": {"watched": ["DOMAIN"], "produced": ["SUBDOMAIN"]},
        "dnsx": {"watched": ["SUBDOMAIN", "DOMAIN"], "produced": ["DNS_RECORD"]},
        "httpx": {"watched": ["SUBDOMAIN", "DOMAIN"], "produced": ["URL", "TECH"]},
        "katana": {"watched": ["URL"], "produced": ["URL", "WEB_PARAMETER"]},
        "nuclei": {"watched": ["URL"], "produced": ["FINDING"]},
        "naabu": {"watched": ["DOMAIN", "SUBDOMAIN"], "produced": ["PORT"]},
        "gau": {"watched": ["DOMAIN"], "produced": ["URL", "WEB_PARAMETER"]},
        "waybackurls": {"watched": ["DOMAIN"], "produced": ["URL"]},
        "hakrawler": {"watched": ["URL"], "produced": ["URL", "WEB_PARAMETER"]},
        "tlsx": {"watched": ["DOMAIN", "SUBDOMAIN"], "produced": ["SUBDOMAIN", "TLS"]},
        "cdncheck": {"watched": ["DOMAIN", "SUBDOMAIN"], "produced": ["CDN"]},
        "asnmap": {"watched": ["DOMAIN"], "produced": ["ASN", "CIDR"]},
    }
    # standard = the full 10-tool passive/active-lite chain
    # (fullscale 2026-12-15 finding 6: waybackurls/hakrawler/tlsx/
    # cdncheck/asnmap used to need deep); deep adds naabu + nuclei.
    RECON_PRESETS = {"light": ["subfinder", "httpx"],
                     "standard": ["subfinder", "asnmap", "dnsx", "tlsx",
                                  "cdncheck", "gau", "waybackurls",
                                  "httpx", "katana", "hakrawler"],
                     "deep": ["subfinder", "asnmap", "dnsx", "tlsx", "cdncheck",
                              "naabu", "gau", "waybackurls", "httpx",
                              "katana", "hakrawler", "nuclei"]}
    # Default event budget per preset when params.eventBudget is
    # absent - wider presets still start bounded; an explicit
    # eventBudget (capped at 5000) overrides.
    RECON_DEFAULT_BUDGETS = {"light": 100, "standard": 250,
                             "deep": 500}
    ANTI_LOGOUT = ("logout", "signout", "sign-out", "/auth/logout")

    def _recon_profile_file(self):
        cfg_dir = self.config.get("_configDir") or os.path.expanduser("~")
        return os.path.join(cfg_dir, "inspecto-recon-profiles.json")

    def _recon_profile_state(self):
        try:
            with open(self._recon_profile_file(), encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_recon_profile_state(self, state):
        try:
            with open(self._recon_profile_file(), "w",
                      encoding="utf-8") as fh:
                json.dump(state, fh, indent=2)
        except OSError:
            pass

    @staticmethod
    def _recon_node_type(value):
        text = str(value)
        return "URL" if "://" in text else "DOMAIN"

    def _recon_children(self, tool, findings):
        """Findings -> child node values, typed by what the tool
        produced: host-like findings re-enter as DOMAIN nodes (so
        subfinder/dnsx/httpx can expand them), URL findings as URL
        nodes (katana/nuclei). FINDING/PORT/DNS_RECORD leaves are
        terminal - recorded, never expanded."""
        children = []
        for f in findings:
            if not isinstance(f, dict):
                continue
            for k in ("url", "matchedAt", "matched-at", "host",
                      "input", "domain"):
                if f.get(k):
                    children.append(str(f[k]))
                    break
        return children

    def cmd_recon(self, params, cid=None):
        preset = params.get("preset") or "standard"
        if preset not in self.RECON_PRESETS:
            raise ValueError("preset must be light, standard or deep")
        targets = params.get("targets") or ([params["target"]] if params.get("target") else [])
        if not targets:
            raise ValueError("params.targets is required")
        for t in targets:
            if "..." in str(t) or "\u2026" in str(t) or " " in str(t):
                raise ValueError("integrity gate: truncated/malformed target %r" % t)
        budget = max(1, min(5000, int(
            params.get("eventBudget")
            or self.RECON_DEFAULT_BUDGETS[preset])))
        max_depth = max(0, min(6, int(params.get("maxDepth")
                                      if params.get("maxDepth") is not None
                                      else 3)))
        scope = params.get("scope")
        scope_config = params.get("scopeConfig")
        has_scope = bool(scope) or bool(
            scope_config and scope_config.get("rules"))
        if params.get("maxScopeDistance") is not None:
            max_distance = max(0, min(3, int(params["maxScopeDistance"])))
        else:
            max_distance = 1 if has_scope else 3
        failure_threshold = max(1, min(10, int(
            params.get("failureThreshold") or 2)))
        cooldown = max(0, int(params.get("profileCooldownSec")
                              if params.get("profileCooldownSec") is not None
                              else 3600))
        chain = self.RECON_PRESETS[preset]
        plan = [{"tool": t, **self.RECON_MODULES[t]} for t in chain]
        profile_state = {} if params.get("resetDisabledProfiles") \
            else self._recon_profile_state()
        now = time.time()
        disabled = {tool for tool, st in profile_state.items()
                    if isinstance(st, dict)
                    and (st.get("disabledUntil") or 0) > now}
        # Validate the nuclei template knob up front (deep preset)
        # so a bad token fails before any tool runs, dryRun included.
        _nuclei_argv, template_filter = nuclei_template_args(params)
        if template_filter and "nuclei" not in chain:
            raise ValueError(
                "templateTags/templateSeverity/templateIds need a "
                "preset that runs nuclei (deep); preset %r does not"
                % preset)
        if params.get("dryRun") or params.get("showResolved"):
            return {"preset": preset, "dryRun": True, "plan": plan,
                    "ok": True, "partial": False,
                    "killSwitched": self.kill_switched(),
                    "templateFilter": template_filter or None,
                    "eventBudget": budget, "maxDepth": max_depth,
                    "maxScopeDistance": max_distance,
                    "disabledProfiles": sorted(disabled),
                    "targets": targets}
        warnings = self.scope_check(params, targets)
        events, nodes, pruned = [], [], []
        spent = 0
        visited = set()          # (tool, value) already expanded
        seen_nodes = set()       # (type, value) already queued
        streaks = {tool: int((profile_state.get(tool) or {}).get(
            "failStreak") or 0) for tool in chain}
        newly_disabled = []

        def enqueue(value, depth, parent):
            key = (self._recon_node_type(value), value)
            if key in seen_nodes:
                return
            seen_nodes.add(key)
            dist = scope_distance(value, scope, scope_config)
            node = {"value": value, "type": key[0], "depth": depth,
                    "scopeDistance": dist, "parent": parent}
            if depth > max_depth:
                pruned.append({**node, "reason": "maxDepth"})
                return
            if dist > max_distance:
                pruned.append({**node, "reason": "scopeDistance"})
                return
            if any(a in value.lower() for a in self.ANTI_LOGOUT):
                pruned.append({**node, "reason": "antiLogout"})
                return
            nodes.append(node)
            frontier.append(node)

        frontier = []
        for t in targets:
            enqueue(str(t), 0, None)
        last_run_at = [0.0]
        emergency_stopped = False
        # Breadth-first: shallow (seed-near) work spends budget first.
        cursor = 0
        while cursor < len(frontier) and not emergency_stopped:
            node = frontier[cursor]
            cursor += 1
            for tool in chain:
                if spent >= budget:
                    break
                module = self.RECON_MODULES[tool]
                if node["type"] not in module["watched"]:
                    continue
                if (tool, node["value"]) in visited:
                    continue
                visited.add((tool, node["value"]))
                if tool in disabled:
                    events.append({"tool": tool, "target": node["value"],
                                   "depth": node["depth"],
                                   "skipped": "profile auto-disabled",
                                   "scopeDistance": node["scopeDistance"]})
                    continue
                cost = 1 + node["scopeDistance"] ** 2
                if spent + cost > budget:
                    pruned.append({**node, "tool": tool,
                                   "reason": "eventBudget"})
                    continue
                spent += cost
                # Pacing: one process per node would reset each
                # tool's baked-in rate cap; enforce the cap across
                # expansions so aggregate rate stays honest.
                rate = int(params.get("ratePerSec")
                           or TOOL_PROFILES[tool]["rateDefault"] or 10)
                wait = last_run_at[0] + 1.0 / max(1, rate) \
                    - time.monotonic()
                if wait > 0:
                    time.sleep(min(wait, 2.0))
                last_run_at[0] = time.monotonic()
                try:
                    tool_params = {
                        "action": "run", "tool": tool,
                        "targets": [node["value"]],
                        "scope": scope, "scopeConfig": scope_config,
                        "scopeMode": params.get("scopeMode"),
                        "ratePerSec": params.get("ratePerSec")}
                    if tool == "nuclei":
                        for key in ("templateTags",
                                    "templateSeverity",
                                    "templateIds"):
                            if params.get(key):
                                tool_params[key] = params[key]
                    out = self.cmd_tools(tool_params, cid=cid)
                    findings = out.get("findings") or []
                    # exitCode None = binary missing/unrunnable: that
                    # is a failing profile too, not a quiet success.
                    failed = not findings and (
                        bool(out.get("timedOut"))
                        or out.get("exitCode") != 0)
                    error = None
                except Exception as exc:
                    findings, failed, error = [], True, str(exc)[:300]
                # Emergency stop mid-run: refund the budget cost
                # and never count it toward the profile
                # auto-disable streak - the tool did not fail, the
                # owner stopped it. It also ends the whole
                # expansion: no further nodes/tools start.
                kill_blocked = bool(error) and error.startswith(
                    "emergency stop")
                if error and error.startswith("emergency stop"):
                    emergency_stopped = True
                if kill_blocked:
                    spent -= cost
                event = {"tool": tool, "target": node["value"],
                         "depth": node["depth"],
                         "scopeDistance": node["scopeDistance"],
                         "cost": 0 if kill_blocked else cost,
                         "failed": bool(failed),
                         "findingCount": len(findings),
                         "findings": findings[:100]}
                if kill_blocked:
                    event["killSwitched"] = False
                    event["costRefunded"] = cost
                if emergency_stopped:
                    event["emergencyStopped"] = True
                if error:
                    event["error"] = error
                events.append(event)
                if failed and not kill_blocked:
                    streaks[tool] = streaks.get(tool, 0) + 1
                    if streaks[tool] >= failure_threshold \
                            and tool not in disabled:
                        disabled.add(tool)
                        newly_disabled.append(tool)
                        profile_state[tool] = {
                            "failStreak": streaks[tool],
                            "disabledUntil": time.time() + cooldown,
                            "lastError": error or "exit/timeout with "
                                                  "zero findings",
                            "disabledAt": int(time.time())}
                        self.audit({"ts": time.time(),
                                    "kind": "recon_profile_disabled",
                                    "tool": tool,
                                    "failStreak": streaks[tool],
                                    "cooldownSec": cooldown})
                elif not failed:
                    if streaks.get(tool):
                        streaks[tool] = 0
                        profile_state.pop(tool, None)
                    for child in self._recon_children(tool, findings):
                        if spent >= budget:
                            pruned.append({
                                "value": child, "depth": node["depth"] + 1,
                                "reason": "eventBudget",
                                "parent": node["value"]})
                            continue
                        enqueue(child, node["depth"] + 1, node["value"])
            if spent >= budget or emergency_stopped:
                break
        # Persist streaks for tools that failed but did not trip yet.
        for tool in chain:
            if tool not in disabled and streaks.get(tool):
                profile_state[tool] = {
                    "failStreak": streaks[tool],
                    "disabledUntil": (profile_state.get(tool) or {}).get(
                        "disabledUntil") or 0}
        self._save_recon_profile_state(profile_state)
        findings_total = sum(e.get("findingCount") or 0 for e in events)
        tools_run = sorted({e["tool"] for e in events
                            if not e.get("skipped")})
        # Envelope honesty (fullscale finding 2): a run where every
        # attempted event errored is ok:false, never a quiet
        # success with findingCount 0; a mixed run is partial:true.
        attempted = [e for e in events if not e.get("skipped")]
        error_count = sum(1 for e in attempted if e.get("failed"))
        success_count = len(attempted) - error_count
        ok = success_count > 0
        partial = bool(error_count and success_count)
        self.audit({"ts": time.time(), "kind": "recon", "preset": preset,
                    "eventBudget": budget, "spent": spent,
                    "maxDepth": max_depth,
                    "maxScopeDistance": max_distance,
                    "findingCount": findings_total,
                    "toolsRun": tools_run,
                    "errorCount": error_count, "partial": partial,
                    "disabledProfiles": sorted(disabled),
                    "exitCode": 0 if ok else 1})
        self._note_job_done()
        return {"preset": preset, "plan": plan, "events": events,
                "ok": ok, "partial": partial,
                "errorCount": error_count,
                "successCount": success_count,
                "skippedCount": len(events) - len(attempted),
                "emergencyStopped": emergency_stopped,
                "locked": self.locked(),
                "killSwitched": self.kill_switched(),
                "templateFilter": template_filter or None,
                "nodes": nodes, "pruned": pruned,
                "eventBudget": budget, "spent": spent,
                "budgetExhausted": spent >= budget,
                "maxDepth": max_depth,
                "maxScopeDistance": max_distance,
                "disabledProfiles": sorted(disabled),
                "newlyDisabledProfiles": newly_disabled,
                "findingCount": findings_total,
                "scopeWarnings": warnings}

    # -- Wand cron: scheduled jobs without an agent awake ---------------
    def _cron_file(self):
        cfg_dir = self.config.get("_configDir") or os.path.expanduser("~")
        return os.path.join(cfg_dir, "inspecto-cron.json")

    def _load_cron_file(self):
        try:
            with open(self._cron_file(), encoding="utf-8") as fh:
                saved = json.load(fh)
            if isinstance(saved, list):
                known = {e.get("name") for e in self.cron_entries}
                self.cron_entries += [e for e in saved
                                      if e.get("name") not in known]
        except (OSError, ValueError):
            pass

    def _save_cron_file(self):
        try:
            with open(self._cron_file(), "w", encoding="utf-8") as fh:
                json.dump(self.cron_entries, fh, indent=2)
        except OSError:
            pass

    @staticmethod
    def cron_due(entry, now):
        if not entry.get("enabled", True):
            return False
        interval = max(60, int(entry.get("intervalSec") or 3600))
        last = entry.get("lastRunAt") or 0
        return now - last >= interval

    def _cron_pressure_reason(self, entry):
        """Invention - pressure valve: heartbeat queue state and the
        owner-idle politeness signal gate heavy scheduled work. A
        due tool cron defers (stays due, reason recorded) while the
        command queue is deep or the owner is actively working,
        instead of piling a nuclei run on top of interactive work.
        Light argv entries are never deferred."""
        if not entry.get("tool") and entry.get("kind") != "tool-update":
            return None
        max_depth = int(self.config.get("cronMaxQueueDepth") or 4)
        if self.dispatcher is not None:
            depth = self.dispatcher.state()["queueDepth"]
            if depth >= max_depth:
                return ("queueDepth %d >= %d" % (depth, max_depth))
        min_idle = self.config.get("cronMinIdleSec")
        if min_idle:
            idle = owner_idle_seconds()
            if idle is not None and idle < int(min_idle):
                return ("owner active (idle %ds < %ds)"
                        % (idle, int(min_idle)))
        return None

    def _run_tool_update(self):
        """Daily scan: compare installed vs latest upstream, update
        when config toolAutoUpdate is on. Result persisted to
        wand-update-state.json next to the config and audited, so
        the Monitor tab can show it without an agent awake."""
        _wi = _wand_install()
        run_tool_update = _wi.run_tool_update
        update_state_path = _wi.update_state_path
        cfg_dir = self.config.get("_configDir") \
            or os.path.expanduser("~")
        state_path = update_state_path(
            os.path.join(cfg_dir, "companion.json"))
        lines = []
        state = run_tool_update(
            auto_update=bool(self.config.get("toolAutoUpdate")),
            progress=lambda tool, msg: lines.append(
                "%s: %s" % (tool, msg)),
            state_path=state_path)
        self.audit({"ts": time.time(), "kind": "tool_update",
                    "exitCode": 1 if state["failed"] else 0,
                    "summary": state["summary"],
                    "outdated": state["outdated"],
                    "updated": state["updated"],
                    "failed": [f["tool"] for f in state["failed"]]})
        return {"exitCode": 1 if state["failed"] else 0,
                "summary": state["summary"],
                "outdated": state["outdated"],
                "updated": state["updated"],
                "failed": [f["tool"] for f in state["failed"]]}

    def cron_tick(self, now=None):
        now = now or time.time()
        ran, deferred = [], []
        generation = self.processes.current_generation()
        with self._cron_lock:
            entries = list(self.cron_entries)
        for entry in entries:
            if generation != self.processes.current_generation():
                break  # Emergency stop: no further cron entries
            if not self.cron_due(entry, now):
                continue
            reason = self._cron_pressure_reason(entry)
            if reason:
                entry["lastDeferred"] = {"at": now, "reason": reason}
                deferred.append({"name": entry.get("name"),
                                 "reason": reason})
                continue
            entry["lastRunAt"] = now
            try:
                if entry.get("kind") == "tool-update":
                    summary = self._run_tool_update()
                elif entry.get("tool"):
                    result = self.cmd_tools({
                        "action": "run", "tool": entry["tool"],
                        "targets": entry.get("targets") or [],
                        "scope": entry.get("scope") or [],
                        "scopeMode": entry.get("scopeMode"),
                        "ratePerSec": entry.get("ratePerSec"),
                        "wordlist": entry.get("wordlist")})
                    summary = {"findingCount": result["findingCount"],
                               "exitCode": result["exitCode"]}
                else:
                    result = self.run_argv(
                        entry.get("profile") or "dev",
                        entry.get("argv") or [],
                        cwd=entry.get("cwd"),
                        timeout=entry.get("timeout") or 600)
                    summary = {"exitCode": result["exitCode"]}
                entry["lastResult"] = {"at": now,
                                       "ok": summary.get("exitCode") in (0, None),
                                       **summary}
            except Exception as exc:
                entry["lastResult"] = {"at": now, "ok": False,
                                       "error": str(exc)}
            ran.append(entry.get("name"))
        self.last_cron_deferred = deferred
        if ran or deferred:
            self._save_cron_file()
        return ran

    def cmd_cron(self, params, _cid=None):
        action = params.get("action") or "list"
        if action == "list":
            return {"action": action, "entries": self.cron_entries}
        if action == "add":
            entry = params.get("entry") or {}
            if not entry.get("name"):
                raise ValueError("cron entry requires name")
            if (not entry.get("argv") and not entry.get("tool")
                    and entry.get("kind") != "tool-update"):
                raise ValueError("cron entry requires argv or tool")
            if (entry.get("tool") and not entry.get("scope")
                    and (entry.get("scopeMode")
                         or self.config.get("scopeMode")) == "strict"):
                raise ValueError(
                    "cron tool entries require scope in strict mode")
            entry.setdefault("intervalSec", 3600)
            entry.setdefault("enabled", True)
            entry["lastRunAt"] = entry.get("lastRunAt") or 0
            self.cron_entries = [e for e in self.cron_entries
                                 if e.get("name") != entry["name"]]
            self.cron_entries.append(entry)
            self._save_cron_file()
            return {"action": action, "added": entry}
        if action in ("remove", "enable", "disable"):
            entry = next((e for e in self.cron_entries
                          if e.get("name") == params.get("name")), None)
            if entry is None:
                raise ValueError("no cron entry " + str(params.get("name")))
            if action == "remove":
                self.cron_entries.remove(entry)
            else:
                entry["enabled"] = action == "enable"
            self._save_cron_file()
            return {"action": action, "name": params.get("name")}
        if action == "run_due":
            ran = self.cron_tick()
            return {"action": action, "ran": ran,
                    "deferred": getattr(self, "last_cron_deferred", [])}
        raise ValueError("companion_cron action must be list, add, "
                         "remove, enable, disable or run_due")

    def cmd_oast(self, params, _cid=None):
        """Room 12a: OAST server lite + interactsh fallback.

        Actions: register / list / poll (registry + interactsh line
        correlation, as before), listen / stop / hits (a local HTTP
        callback listener: opt-in, loopback by default, TTL-bound,
        correlation label in the first path segment or Host label).
        If the listener cannot bind, listen falls back to interactsh
        (detect + registry probe) and says so - it never pretends a
        local callback exists when it does not. The listener is the
        one deliberate exception to "no inbound ports": it exists
        only between listen and stop/TTL, on the bind the owner
        chose, and non-loopback binds carry a loud warning."""
        action = params.get("action", "list")
        with self._oast_lock:
            return self._cmd_oast_locked(action, params)

    def _cmd_oast_locked(self, action, params):
        registry = load_oast(self.config)
        probes = registry.setdefault("probes", {})
        if action == "listen":
            if self.oast_listener is not None \
                    and self.oast_listener.running:
                return {"action": action, "mode": "local-listener",
                        **self.oast_listener.describe(),
                        "note": "listener already running"}
            bind = params.get("bind") or self.config.get(
                "oastBind") or "127.0.0.1"
            port = int(params.get("port")
                       if params.get("port") is not None
                       else (self.config.get("oastPort") or 0))
            ttl = max(10, min(86400, int(params.get("ttlSec") or 3600)))
            listener = OastListener(self, bind, port, ttl)
            try:
                listener.start()
            except OSError as exc:
                if params.get("fallback") == "none":
                    raise ValueError("oast listener bind failed: %s"
                                     % exc)
                # interactsh fallback: honest mode label, tool state,
                # and a registry probe when a domain is available.
                detect = self.cmd_tools({"action": "detect",
                                         "tool": "interactsh-client"})
                out = {"action": action, "mode": "interactsh-fallback",
                       "listenerError": str(exc),
                       "interactsh": detect,
                       "note": "local listener could not bind; use "
                               "interactsh-client for callbacks and "
                               "feed its JSON lines to action=poll"}
                if params.get("domain") or self.config.get("oastDomain"):
                    reg = self._cmd_oast_locked("register", params)
                    out["probe"] = reg["probe"]
                self.audit({"kind": "oast_listen_fallback",
                            "error": str(exc)[:200]})
                return out
            self.oast_listener = listener
            self.audit({"kind": "oast_listen", "bind": bind,
                        "port": listener.port, "ttlSec": ttl})
            out = {"action": action, "mode": "local-listener",
                   **listener.describe()}
            if bind not in ("127.0.0.1", "localhost", "::1"):
                out["warning"] = ("non-loopback bind %s: this port is "
                                  "reachable from the network until "
                                  "stop/TTL; correlation labels are "
                                  "the only gate" % bind)
            return out
        if action == "stop":
            listener, self.oast_listener = self.oast_listener, None
            if listener is None:
                return {"action": action, "stopped": False,
                        "note": "no local listener was running"}
            hits = listener.hits()
            listener.stop()
            self.audit({"kind": "oast_stop", "hits": len(hits)})
            return {"action": action, "stopped": True,
                    "hits": hits,
                    "correlated": [h for h in hits if h["correlated"]]}
        if action == "hits":
            if self.oast_listener is None \
                    or not self.oast_listener.running:
                return {"action": action, "listenerRunning": False,
                        "hits": [], "correlated": [],
                        "note": "no local listener; use listen, or "
                                "poll with interactsh lines"}
            hits = self.oast_listener.hits()
            return {"action": action, "listenerRunning": True,
                    **self.oast_listener.describe(),
                    "hits": hits,
                    "correlated": [h for h in hits if h["correlated"]],
                    "tripwireRuns": list(
                        self.oast_listener.tripwire_runs)}
        if action == "register":
            target = params.get("target")
            scope_warnings = self.scope_check(
                params, [target] if target else [])
            domain = params.get("domain") or self.config.get("oastDomain")
            listener = self.oast_listener
            if not domain and not (listener and listener.running):
                raise ValueError(
                    "oast register requires params.domain, config "
                    "oastDomain, or a running local listener "
                    "(action=listen first)")
            corr = params.get("correlationId") or _secrets.token_hex(6)
            payloads = {}
            if domain:
                host = corr + "." + str(domain).strip(".")
                payloads = {"dns": host,
                            "http": "https://" + host + "/",
                            "smtp": "probe@" + host}
            if listener and listener.running:
                shown_bind = listener.bind
                if shown_bind in ("0.0.0.0", "::"):
                    shown_bind = "127.0.0.1"
                if ":" in shown_bind:
                    shown_bind = "[%s]" % shown_bind
                payloads["httpLocal"] = "http://%s:%d/%s/" % (
                    shown_bind, listener.port, corr)
                if not domain:
                    payloads["http"] = payloads["httpLocal"]
            probe = {
                "correlationId": corr, "lane": params.get("lane"),
                "probeId": params.get("probeId"), "target": target,
                "registeredAt": int(time.time()),
                "payloads": payloads,
                # Tripwire (invention): a correlated local hit can
                # fire one bounded recon run against the probe
                # target - blind callback becomes graph seed while
                # the lane is still warm. Opt-in per probe only.
                "autoRecon": bool(params.get("autoRecon")),
                "onHit": params.get("onHit") or {},
                "scope": params.get("scope"),
                "scopeConfig": params.get("scopeConfig"),
            }
            probes[corr] = probe
            save_oast(self.config, registry)
            self.audit({"kind": "oast_register", "correlationId": corr,
                                    "lane": probe["lane"],
                                    "targetHost": target_host(target or "")})
            return {"action": action, "probe": probe,
                    "scopeWarnings": scope_warnings}
        if action == "list":
            return {"action": action, "probes": list(probes.values()),
                    "listenerRunning": bool(
                        self.oast_listener
                        and self.oast_listener.running)}
        if action == "poll":
            lines = params.get("interactions") or []
            log_file = params.get("logFile")
            if log_file:
                path = self.require_fence(log_file)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            interactions = parse_oast_interactions(lines)
            hits = correlate_oast(interactions, probes)
            local_hits = self.oast_listener.hits() if (
                self.oast_listener and self.oast_listener.running) else []
            self.audit({"kind": "oast_poll", "interactions": len(hits),
                                "correlated": sum(1 for h in hits
                                                  if h["correlated"]),
                                "localHits": len(local_hits)})
            return {"action": action, "hits": hits,
                    "correlated": [h for h in hits if h["correlated"]],
                    "localHits": local_hits,
                    "note": "callback infrastructure is Danny's; scope "
                            "is warn-and-log unless strict"}
        if action == "detect":
            return self.cmd_tools({"action": "detect",
                              "tool": "interactsh-client"})
        raise ValueError("companion_oast action must be register, list, "
                         "poll, detect, listen, stop or hits")

    def cmd_race(self, params, _cid=None):
        """Room 12b: race attempt, honestly labeled.

        mode auto (default): HTTPS targets try a real HTTP/2
        single-packet attempt first - all streams' HEADERS frames
        are sent with END_STREAM withheld, then every final DATA
        frame leaves in ONE sendall. singlePacket is true only when
        that actually happened over a negotiated h2 connection.
        Anything else (no ALPN h2, h2c refused, stream cap, parse
        failure) falls back to the barrier-released parallel burst
        with singlePacket false and the attempt error recorded.
        mode barrier skips h2; mode h2 also tries cleartext h2c."""
        url = params.get("url")
        if not url:
            raise ValueError("companion_race requires params.url")
        scope_warnings = self.scope_check(
            params, [url, params.get("stateUrl")])
        count = min(50, max(2, int(params.get("count") or 20)))
        method = str(params.get("method") or "POST").upper()
        headers = params.get("headers") or {}
        body = params.get("body")
        state_url = params.get("stateUrl")
        mode = str(params.get("mode") or "auto").lower()
        if mode in ("single-packet", "singlepacket"):
            mode = "h2"
        if mode not in ("auto", "barrier", "h2"):
            raise ValueError("race mode must be auto, barrier or h2")
        generation = self.processes.current_generation()
        before = _state_snapshot(state_url, headers)
        race_started = time.time()
        h2_attempt = {"attempted": False}
        result = None
        want_h2 = mode == "h2" or (
            mode == "auto" and url.lower().startswith("https://"))
        if want_h2:
            try:
                result = _h2_single_packet_race(
                    url, method, headers, body, count,
                    timeout=float(params.get("timeout") or 20))
                h2_attempt = {"attempted": True, "ok": True,
                              "alpn": result.pop("alpn", None),
                              "streamsReleased":
                                  result.get("count"),
                              "singleWrite": True}
            except H2RaceReleasedError as exc:
                h2_attempt = {"attempted": True, "ok": False,
                              "released": True,
                              "error": str(exc)[:300]}
                result = exc.partial
                result.pop("alpn", None)
            except Exception as exc:
                h2_attempt = {"attempted": True, "ok": False,
                              "error": str(exc)[:300]}
                result = None
        if result is None:
            # No burst after Emergency stop landed during the
            # h2 attempt / state snapshot.
            self.processes.check_generation(generation)
            barrier = _threading.Barrier(count)
            results = [None] * count
            started = [time.perf_counter()]
            threads = [_threading.Thread(
                target=_race_request,
                args=(url, method, headers, body, barrier, results,
                      i, started))
                for i in range(count)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=60)
            done = [r for r in results if r]
            offsets = [r["startOffsetMs"] for r in done]
            durations = [r["durationMs"] for r in done]
            result = {
                "method": "parallel-burst-barrier-release",
                "transport": "http/1.1-parallel",
                "singlePacket": False,
                "note": "barrier-released parallel burst; true HTTP/2 "
                        "single-packet framing is not claimed" + (
                            " (h2 attempt failed: %s)"
                            % h2_attempt["error"]
                            if h2_attempt.get("attempted")
                            and not h2_attempt.get("ok") else ""),
                "count": count, "results": done,
                "startSpreadMs": round(max(offsets) - min(offsets), 2)
                                 if offsets else None,
                "durationMedianMs": round(
                    _statistics.median(durations), 2) if durations else None,
            }
        done = result.get("results") or []
        statuses = {}
        for r in done:
            statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
        result["statuses"] = statuses
        result["scopeWarnings"] = scope_warnings
        result["requestedMode"] = mode
        result["h2Attempt"] = h2_attempt
        try:
            import h2  # noqa: F401
            result["h2Available"] = True
        except Exception:
            # The h2 attempt above is stdlib framing, not the h2
            # package; this flag only reports the optional library.
            result["h2Available"] = False
        after = _state_snapshot(state_url, headers)
        result["stateBefore"] = before
        result["stateAfter"] = after
        result["stateChanged"] = bool(
            before and after
            and before.get("sha256") != after.get("sha256"))
        # Verdict fusion (invention): statuses alone lie (a 200 can
        # be an idempotent replay); fuse status spread, state diff
        # and any correlated OAST hit inside the race window into
        # one labeled verdict with its evidence, never a bare claim.
        successes = sum(n for code, n in statuses.items()
                        if code.isdigit() and 200 <= int(code) < 300)
        oast_hits = []
        if self.oast_listener is not None \
                and self.oast_listener.running:
            oast_hits = [h for h in self.oast_listener.hits()
                         if h["correlated"]
                         and h["ts"] >= race_started - 1]
        result["oastHitsDuringRace"] = oast_hits
        if successes > 1 and result["stateChanged"]:
            verdict = "likely-race-win"
        elif successes == 1 and result["stateChanged"]:
            verdict = "single-winner-observed"
        elif successes > 1:
            verdict = "multiple-success-no-state-proof"
        elif successes == 1:
            verdict = "single-success-no-state-proof"
        else:
            verdict = "no-success-observed"
        result["verdict"] = {
            "label": verdict, "successes": successes,
            "stateChanged": result["stateChanged"],
            "oastCorrelatedHits": len(oast_hits),
            "confidence": "indicator-only - confirm by replaying "
                          "the winning request serially"}
        self.audit({"kind": "race_run", "host": target_host(url),
                    "count": result.get("count") or count,
                    "transport": result.get("transport"),
                    "singlePacket": result.get("singlePacket"),
                    "verdict": verdict, "statuses": statuses})
        return result

    def cmd_parser(self, params, _cid=None):
        base_url = params.get("baseUrl") or params.get("url")
        if not base_url:
            raise ValueError("companion_parser requires params.baseUrl")
        scope_warnings = self.scope_check(
            params, [base_url, params.get("jsonEndpoint")])
        generation = self.processes.current_generation()
        baseline = _raw_probe(base_url)
        results = []
        for probe in parser_probe_plan(base_url):
            self.processes.check_generation(generation)
            url = parser_probe_url(base_url, probe["path"])
            result = _raw_probe(url)
            results.append({**probe, "url": url, **result,
                            "differential": parser_differential(
                                baseline, result),
                            "confidence": "indicator-only"})
        json_url = params.get("jsonEndpoint") or base_url
        if True:  # permissive scope: json probes always run
            dup = _raw_probe(json_url, method="POST",
                             headers={"Content-Type": "application/json"},
                             body='{"inspectoProbe":1,"inspectoProbe":2}')
            results.append({"id": "duplicate-json-keys", "url": json_url,
                            **dup,
                            "differential": bool(dup.get("status") and
                                                 200 <= dup["status"] < 300),
                            "confidence": "indicator-only",
                            "note": "2xx on duplicate keys: verify which "
                                    "value the parser kept"})
            charset = _raw_probe(
                json_url, method="POST",
                headers={"Content-Type":
                         "application/json; charset=utf-7"},
                body='{"inspectoProbe":1}')
            results.append({"id": "charset-utf7", "url": json_url,
                            **charset,
                            "differential": parser_differential(
                                dup, charset),
                            "confidence": "indicator-only"})
        cache = _raw_probe(base_url,
                           headers={"X-Forwarded-Host":
                                    "inspecto-probe.invalid"})
        results.append({"id": "cache-unkeyed-header", "url": base_url,
                        **cache,
                        "differential": "inspecto-probe.invalid" in
                                        str(cache.get("location") or ""),
                        "confidence": "indicator-only",
                        "note": "reflection in Location suggests unkeyed "
                                "header reaches cache key space"})
        self.audit({"kind": "parser_probe", "host": target_host(base_url),
                               "probes": len(results)})
        return {"baseUrl": base_url, "scopeWarnings": scope_warnings,
                "baseline": baseline,
                "results": results,
                "note": "detection probes only, non-destructive; "
                        "smuggling is reported as indicators, never "
                        "exploited"}


    # -- companion_proxy: one-toggle gateway -------------------------
    def gateway_manager(self):
        if self._gateway is None:
            self._gateway = GatewayManager(self.config,
                                           fences=self.fences)
        return self._gateway

    def cmd_proxy(self, params, _cid=None):
        """companion_proxy {action: on|off|status}. One toggle for
        the SSH-tunnel + sing-box gateway. Paths, SSH exit details
        and secrets come from the existing gateway package / local
        config only - wire params cannot supply them. Token auth
        is the relay dispatch gate, as for every companion type;
        every toggle is audited (no secrets, no exit IP)."""
        params = params or {}
        action = str(params.get("action") or "status").lower()
        if action not in ("on", "off", "status"):
            raise ValueError("unknown proxy action: " + action)
        expires = params.get("expiresAt")
        if expires is not None:
            try:
                exp_ms = float(expires)
            except (TypeError, ValueError):
                raise ValueError("expiresAt must be epoch ms")
            if exp_ms < time.time() * 1000:
                raise ValueError("companion_proxy command expired")
        lane = params.get("lane")
        if lane is not None and lane not in ("exit-vm", "direct"):
            raise ValueError("unknown proxy lane: " + str(lane))
        manager = self.gateway_manager()
        if action == "on":
            try:
                timeout = float(params.get("timeoutSec") or 25)
            except (TypeError, ValueError):
                raise ValueError("timeoutSec must be a number")
            out = manager.on(timeout_sec=timeout)
        elif action == "off":
            out = manager.off()
        else:
            out = manager.status(
                exit_ip=params.get("exitIp") is not False)
        out.setdefault("gatewayHealthy", bool(out.get("healthy")))
        out.setdefault("gateway", "127.0.0.1:18080")
        if lane:
            out["lane"] = lane
        self.audit({"ts": time.time(), "kind": "companion_proxy",
                    "action": action, "ok": bool(out.get("ok")),
                    "running": bool(out.get("running")),
                    "needsSetup": bool(out.get("needsSetup"))})
        return out

    def dispatch(self, cmd):
        handlers = {"companion_exec": self.cmd_exec,
                    "companion_job": self.cmd_job,
                    "companion_file": self.cmd_file,
                    "companion_lab": self.cmd_lab,
                    "companion_sysinfo": self.cmd_sysinfo,
                    "companion_tools": self.cmd_tools,
                    "companion_cron": self.cmd_cron,
                    "companion_oast": self.cmd_oast,
                    "companion_race": self.cmd_race,
                    "companion_parser": self.cmd_parser,
                    "companion_recon": self.cmd_recon,
                    "companion_profile": self.cmd_profile,
                    "companion_download": self.cmd_download,
                    "companion_otp_sms": self.cmd_otp_sms,
                    "companion_proxy": self.cmd_proxy}
        handler = handlers.get(cmd.get("type"))
        if not handler:
            raise ValueError("unknown companion command: " + str(cmd.get("type")))
        # Generation scope: Emergency stop mid-command refuses the
        # next subprocess spawn inside this command. The dispatcher
        # already set a baseline for queued work; keep that one so
        # a stop while queued is honoured too.
        if self.processes.baseline() is not None:
            return handler(cmd.get("params") or {}, cmd.get("id"))
        with self.processes.scope():
            return handler(cmd.get("params") or {}, cmd.get("id"))



# ---------- Tier 8: OAST, race engine, parser differentials ----------
import secrets as _secrets
import statistics as _statistics
import threading as _threading
import urllib.error as _urlerr
import urllib.request as _urlreq

TOOL_PROFILES["interactsh-client"] = {
    "binary": "interactsh-client",
    "versionArgv": ["interactsh-client", "-version"],
    "install": {"go": ["go", "install", "-v",
                       "github.com/projectdiscovery/interactsh/cmd/"
                       "interactsh-client@latest"]},
    "rateFlag": None, "rateMax": 0, "rateDefault": 0,
    "timeout": 120,
    "durationSec": 15,
        "argv": lambda targets, rate: ["interactsh-client", "-json", "-duc", "-auth=false"],
}


def oast_registry_path(config):
    cfg_dir = (config or {}).get("_configDir") or os.path.expanduser("~")
    return os.path.join(cfg_dir, "inspecto-oast.json")


def load_oast(config=None):
    try:
        with open(oast_registry_path(config), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {"probes": {}}
    except Exception:
        return {"probes": {}}


def save_oast(config, data):
    with open(oast_registry_path(config), "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)


def parse_oast_interactions(lines):
    """Interactsh JSON lines -> structured interactions."""
    out = []
    for line in lines:
        line = str(line).strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        host = rec.get("full-id") or rec.get("unique-id") or \
            rec.get("host") or ""
        out.append({
            "protocol": rec.get("protocol") or rec.get("type"),
            "host": host,
            "remoteAddress": rec.get("remote-address") or
                             rec.get("remoteAddress"),
            "timestamp": rec.get("timestamp"),
            "rawRequestBytes": len(rec.get("raw-request") or ""),
        })
    return out


def correlate_oast(interactions, probes):
    """Match interaction hosts back to registered probe correlation ids."""
    hits = []
    for hit in interactions:
        host = str(hit.get("host") or "")
        matched = None
        for corr, probe in probes.items():
            if corr in host:
                matched = corr
                break
        hits.append({**hit, "correlationId": matched,
                     "probe": probes.get(matched) if matched else None,
                     "correlated": matched is not None})
    return hits


class OastListener:
    """Room 12a local callback listener (HTTP only, stdlib).

    Records method/path/host/remote/body-hash per hit - never body
    content. Correlation label = first path segment, or first Host
    label when the path carries none. TTL auto-stop is enforced by
    a timer thread; stop() is idempotent. A correlated hit on a
    probe registered with autoRecon fires the tripwire: one bounded
    recon run (budget from onHit, hard-capped) in a daemon thread,
    once per probe."""

    def __init__(self, companion, bind, port, ttl_sec):
        self.companion = companion
        self.bind = bind
        self.requested_port = port
        self.port = port
        self.ttl_sec = ttl_sec
        self.started_at = None
        self.running = False
        self._server = None
        self._thread = None
        self._timer = None
        self._hits = []
        self._lock = threading.Lock()
        self.tripwire_runs = []
        self._tripwire_fired = set()

    def start(self):
        import http.server
        listener = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _record(self):
                self.close_connection = True
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(min(length, 65536)) \
                    if length else b""
                listener._on_hit({
                    "ts": time.time(), "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host"),
                    "remoteAddress": self.client_address[0],
                    "userAgent": self.headers.get("User-Agent"),
                    "contentType": self.headers.get("Content-Type"),
                    "bodyBytes": length,
                    "bodySha256": hashlib.sha256(body).hexdigest()
                    if body else None,
                })
                payload = b"ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _record
            do_POST = _record
            do_PUT = _record
            do_HEAD = _record

            def log_message(self, *args):
                pass

        server_cls = http.server.ThreadingHTTPServer
        if ":" in str(self.bind):
            import socket as _sock
            class server_cls(http.server.ThreadingHTTPServer):
                address_family = _sock.AF_INET6
        self._server = server_cls((self.bind, self.requested_port),
                                  Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.started_at = time.time()
        self.running = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True,
            name="wand-oast-listener")
        self._thread.start()
        self._timer = threading.Timer(self.ttl_sec, self.stop)
        self._timer.daemon = True
        self._timer.start()
        return self

    def stop(self):
        if not self.running:
            return
        self.running = False
        if self._timer:
            self._timer.cancel()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        if self.companion.oast_listener is self:
            self.companion.oast_listener = None

    def describe(self):
        return {"bind": self.bind, "port": self.port,
                "ttlSec": self.ttl_sec,
                "startedAt": self.started_at,
                "expiresAt": (self.started_at + self.ttl_sec)
                if self.started_at else None,
                "hitCount": len(self._hits)}

    @staticmethod
    def _label(hit):
        path = str(hit.get("path") or "/").split("?")[0]
        segment = path.strip("/").split("/")[0] if path.strip("/") else ""
        if segment:
            return segment
        host = str(hit.get("host") or "").split(":")[0]
        return host.split(".")[0] if host else ""

    def _on_hit(self, hit):
        hit["label"] = self._label(hit)
        with self._lock:
            self._hits.append(hit)
            self._hits = self._hits[-1000:]
        probes = load_oast(self.companion.config).get("probes") or {}
        probe = probes.get(hit["label"])
        if probe and probe.get("autoRecon") \
                and hit["label"] not in self._tripwire_fired:
            self._tripwire_fired.add(hit["label"])
            threading.Thread(target=self._tripwire, args=(probe,),
                             daemon=True,
                             name="wand-oast-tripwire").start()

    def _tripwire(self, probe):
        on_hit = probe.get("onHit") or {}
        target = probe.get("target") or ""
        seed = target_host(target) or target
        run = {"correlationId": probe.get("correlationId"),
               "seed": seed, "at": time.time()}
        try:
            out = self.companion.cmd_recon({
                "preset": on_hit.get("reconPreset") or "light",
                "targets": [seed],
                "eventBudget": max(1, min(200, int(
                    on_hit.get("eventBudget") or 25))),
                "maxDepth": on_hit.get("maxDepth", 2),
                "maxScopeDistance": on_hit.get("maxScopeDistance", 1),
                "scope": probe.get("scope"),
                "scopeConfig": probe.get("scopeConfig"),
            })
            run.update({"ok": True, "spent": out["spent"],
                        "findingCount": out["findingCount"],
                        "disabledProfiles": out["disabledProfiles"]})
        except Exception as exc:
            run.update({"ok": False, "error": str(exc)[:300]})
        with self._lock:
            self.tripwire_runs.append(run)
        self.companion.audit({"kind": "oast_tripwire_recon",
                              "correlationId": run["correlationId"],
                              "ok": run["ok"]})

    def hits(self):
        probes = load_oast(self.companion.config).get("probes") or {}
        with self._lock:
            raw = list(self._hits)
        out = []
        for hit in raw:
            probe = probes.get(hit["label"])
            entry = {**hit, "correlationId": hit["label"]
                     if probe else None,
                     "probe": probe, "correlated": probe is not None}
            if probe and probe.get("target"):
                # Recon-seed suggestion: the callback proves the
                # target reaches out; price its distance so the
                # operator can decide whether graph expansion is
                # worth budget (tripwire does it automatically
                # only when the probe opted in).
                entry["reconSeed"] = {
                    "target": target_host(probe["target"]),
                    "scopeDistance": scope_distance(
                        probe["target"], probe.get("scope"),
                        probe.get("scopeConfig")),
                    "suggestedPreset": "light",
                    "suggestedEventBudget": 25}
            out.append(entry)
        return out


# ---------- Room 12b: stdlib HTTP/2 single-packet attempt ----------
# Minimal HPACK encoder (literal without indexing, raw strings - no
# Huffman needed to SEND) and just enough frame parsing to read
# server SETTINGS and response :status. Status values that arrive
# Huffman-coded are reported as None rather than guessed.

def _hpack_int(value, prefix_bits, first_byte):
    limit = (1 << prefix_bits) - 1
    if value < limit:
        return bytes([first_byte | value])
    out = bytes([first_byte | limit])
    value -= limit
    while value >= 128:
        out += bytes([(value % 128) + 128])
        value //= 128
    return out + bytes([value])


def _hpack_string(text):
    data = str(text).encode("utf-8", "replace")
    return _hpack_int(len(data), 7, 0) + data


def _hpack_literal(name, value):
    # 0000xxxx, name index 0 = literal name follows.
    return b"\x00" + _hpack_string(name) + _hpack_string(value)


def _h2_frame(frame_type, flags, stream_id, payload):
    return (len(payload).to_bytes(3, "big") + bytes([frame_type, flags])
            + (stream_id & 0x7fffffff).to_bytes(4, "big") + payload)


_H2_STATIC_STATUS = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400,
                     13: 404, 14: 500}


def _hpack_decode_status(block):
    """Extract :status from a HEADERS block, or None. Handles
    indexed fields and literal forms with raw (non-Huffman) values;
    dynamic-table name references for :status (index 8) included."""
    i = 0

    def read_int(pos, prefix_bits):
        limit = (1 << prefix_bits) - 1
        value = block[pos] & limit
        pos += 1
        if value < limit:
            return value, pos
        shift = 0
        while pos < len(block):
            byte = block[pos]
            pos += 1
            value += (byte & 127) << shift
            shift += 7
            if not byte & 128:
                break
        return value, pos

    def read_string(pos):
        if pos >= len(block):
            return None, pos
        huffman = bool(block[pos] & 0x80)
        length, pos = read_int(pos, 7)
        raw = block[pos:pos + length]
        if huffman:
            return None, pos + length
        return raw.decode("utf-8", "replace"), pos + length

    while i < len(block):
        byte = block[i]
        if byte & 0x80:  # indexed field
            index, i = read_int(i, 7)
            if index in _H2_STATIC_STATUS:
                return _H2_STATIC_STATUS[index]
        elif byte & 0x40:  # literal, incremental indexing
            index, i = read_int(i, 6)
            if index == 0:
                _name, i = read_string(i)
            value, i = read_string(i)
            if index == 8 and value and value.isdigit():
                return int(value)
        elif byte & 0x20:  # dynamic table size update
            _size, i = read_int(i, 5)
        else:  # literal without / never indexing (0000 / 0001)
            index, i = read_int(i, 4)
            if index == 0:
                _name, i = read_string(i)
            value, i = read_string(i)
            if index == 8 and value and value.isdigit():
                return int(value)
    return None


class H2RaceReleasedError(Exception):
    def __init__(self, message, partial):
        super().__init__(message)
        self.partial = partial


def _h2_single_packet_race(url, method, headers, body, count,
                           timeout=20):
    """One connection, N streams, HEADERS withheld from END_STREAM,
    all final DATA frames in a single sendall. Raises on any
    infeasibility so the caller can fall back honestly."""
    from urllib.parse import urlparse
    parsed = urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    host = parsed.hostname
    if not host:
        raise ValueError("race url has no host")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    body_bytes = body.encode() if isinstance(body, str) else (body or b"")
    if len(body_bytes) * count > 60000:
        raise ValueError(
            "body x count exceeds default HTTP/2 flow-control window; "
            "single-packet release would stall")
    raw = socket.create_connection((host, port), timeout=timeout)
    alpn = None
    try:
        if scheme == "https":
            # Fresh context: ALPN is per-connection state and must
            # not mutate the shared verified context.
            try:
                import certifi
                ctx = ssl.create_default_context(
                    cafile=certifi.where())
            except Exception:
                ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2", "http/1.1"])
            sock = ctx.wrap_socket(raw, server_hostname=host)
            alpn = sock.selected_alpn_protocol()
            if alpn != "h2":
                raise ValueError(
                    "server did not negotiate h2 via ALPN (got %r)"
                    % alpn)
        else:
            sock = raw
            alpn = "h2c-prior-knowledge"
        sock.settimeout(timeout)
        # Client preface + empty SETTINGS.
        sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                     + _h2_frame(0x4, 0, 0, b""))
        buffer = b""
        max_streams = count
        deadline = time.time() + min(timeout, 10)

        def read_exactly(n):
            nonlocal buffer
            while len(buffer) < n:
                chunk = sock.recv(65536)
                if not chunk:
                    raise ValueError("connection closed by server")
                buffer += chunk
            out, buffer = buffer[:n], buffer[n:]
            return out

        def read_frame():
            header = read_exactly(9)
            length = int.from_bytes(header[:3], "big")
            return (header[3], header[4],
                    int.from_bytes(header[5:9], "big") & 0x7fffffff,
                    read_exactly(length) if length else b"")

        # Server SETTINGS first (may arrive with WINDOW_UPDATE etc).
        got_settings = False
        while not got_settings and time.time() < deadline:
            ftype, flags, sid, payload = read_frame()
            if ftype == 0x4 and not flags & 0x1:
                got_settings = True
                for off in range(0, len(payload) - 5, 6):
                    ident = int.from_bytes(payload[off:off + 2], "big")
                    value = int.from_bytes(payload[off + 2:off + 6],
                                           "big")
                    if ident == 0x3 and value:
                        max_streams = min(count, value)
                sock.sendall(_h2_frame(0x4, 0x1, 0, b""))  # SETTINGS ACK
            elif ftype == 0x7:  # GOAWAY
                raise ValueError("server sent GOAWAY before requests")
        if not got_settings:
            raise ValueError("no HTTP/2 SETTINGS from server "
                             "(not an h2 endpoint)")
        streams = list(range(1, 2 * max_streams, 2))
        header_fields = [(":method", method), (":scheme", scheme),
                         (":path", path),
                         (":authority", parsed.netloc)]
        for name, value in (headers or {}).items():
            lname = str(name).lower()
            if lname in ("host", "connection", "content-length",
                         "transfer-encoding"):
                continue
            header_fields.append((lname, str(value)))
        if body_bytes:
            header_fields.append(
                ("content-length", str(len(body_bytes))))
        block = b"".join(_hpack_literal(n, v)
                         for n, v in header_fields)
        # Phase 1: HEADERS for every stream, END_STREAM withheld.
        sock.sendall(b"".join(
            _h2_frame(0x1, 0x4, sid, block) for sid in streams))
        # Phase 2: the release - every final DATA frame (body or
        # empty) in ONE sendall. This is the single-packet attempt;
        # TCP segmentation below sendall is kernel/NIC territory
        # and the result says so.
        release = b"".join(
            _h2_frame(0x0, 0x1, sid, body_bytes) for sid in streams)
        released_at = time.perf_counter()
        sock.sendall(release)
        results = {sid: {"i": idx, "status": None, "bytes": 0,
                         "error": None, "startOffsetMs": 0.0,
                         "durationMs": None}
                   for idx, sid in enumerate(streams)}
        finished = set()
        header_fragments = {}
        deadline = time.time() + timeout
        while len(finished) < len(streams) and time.time() < deadline:
            try:
                ftype, flags, sid, payload = read_frame()
            except (socket.timeout, TimeoutError):
                break
            now_ms = round((time.perf_counter() - released_at) * 1000, 2)
            if ftype in (0x1, 0x9) and sid in results:
                # HEADERS / CONTINUATION: accumulate until END_HEADERS
                frag = payload
                if ftype == 0x1:
                    if flags & 0x8:  # PADDED
                        frag = frag[1:len(frag) - frag[0]] \
                            if frag else frag
                    if flags & 0x20:  # PRIORITY precedes block
                        frag = frag[5:]
                header_fragments[sid] = \
                    header_fragments.get(sid, b"") + frag
                if flags & 0x4:  # END_HEADERS
                    status = _hpack_decode_status(
                        header_fragments.pop(sid, b""))
                    if status is not None:
                        results[sid]["status"] = status
                if results[sid]["durationMs"] is None:
                    results[sid]["durationMs"] = now_ms
            elif ftype == 0x0 and sid in results:  # DATA
                results[sid]["bytes"] += len(payload)
            elif ftype == 0x3 and sid in results:  # RST_STREAM
                results[sid]["error"] = "stream reset by server"
            elif ftype == 0x6:  # PING -> ACK
                sock.sendall(_h2_frame(0x6, 0x1, 0, payload[:8]))
            if sid in results and flags & 0x1 and ftype in (0x0, 0x1):
                finished.add(sid)
                if results[sid]["durationMs"] is None:
                    results[sid]["durationMs"] = now_ms
            if ftype == 0x3 and sid in results:
                finished.add(sid)
        done = [results[sid] for sid in streams]
        if not any(r["status"] is not None for r in done):
            raise H2RaceReleasedError(
                "h2 streams released but no parseable :status "
                "responses (%d/%d streams finished); not re-running "
                "as a barrier burst - the requests already executed"
                % (len(finished), len(streams)),
                {"method": "http2-single-packet-attempt",
                 "transport": "http/2", "alpn": alpn,
                 "singlePacket": True, "singleWrite": True,
                 "count": len(streams), "requestedCount": count,
                 "results": done, "startSpreadMs": 0.0,
                 "durationMedianMs": None,
                 "note": "released over h2 but statuses unparseable "
                         "(e.g. Huffman/dynamic-table encoding); "
                         "barrier fallback refused to avoid "
                         "double-firing the race"})
        durations = [r["durationMs"] for r in done
                     if r["durationMs"] is not None]
        return {
            "method": "http2-single-packet-attempt",
            "transport": "http/2",
            "alpn": alpn,
            "singlePacket": True,
            "singleWrite": True,
            "note": "all final DATA frames left in one sendall on "
                    "one h2 connection; TCP segmentation below "
                    "sendall is kernel/NIC dependent, so this is a "
                    "single-write release, not a wire guarantee",
            "count": len(streams),
            "requestedCount": count,
            "cappedByServerMaxStreams": len(streams) < count,
            "results": done,
            "startSpreadMs": 0.0,
            "durationMedianMs": round(_statistics.median(durations), 2)
                                if durations else None,
        }
    finally:
        try:
            raw.close()
        except Exception:
            pass




_SSL_CTX = None
def _ssl_context():
    """Verified TLS context; certifi bundle when the stdlib store is
    empty (seen live on Windows Python 3.12: CERTIFICATE_VERIFY_FAILED
    on every race/parser probe). Never unverified."""
    global _SSL_CTX
    if _SSL_CTX is None:
        import ssl
        try:
            import certifi
            _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def _race_request(url, method, headers, body, barrier, results, index,
                  started):
    barrier.wait(timeout=30)
    t0 = time.perf_counter()
    req = _urlreq.Request(url, method=method,
                          data=body.encode() if body else None,
                          headers=headers or {})
    status, nbytes, error = None, 0, None
    try:
        with _urlreq.urlopen(req, timeout=20, context=_ssl_context()) as resp:
            data = resp.read(200000)
            status, nbytes = resp.status, len(data)
    except _urlerr.HTTPError as e:
        status = e.code
        try:
            nbytes = len(e.read(200000))
        except Exception:
            pass
    except Exception as e:
        error = str(e)
    results[index] = {
        "i": index, "status": status, "bytes": nbytes, "error": error,
        "startOffsetMs": round((t0 - started[0]) * 1000, 2),
        "durationMs": round((time.perf_counter() - t0) * 1000, 2),
    }


def _state_snapshot(url, headers):
    if not url:
        return None
    req = _urlreq.Request(url, headers=headers or {})
    try:
        with _urlreq.urlopen(req, timeout=20, context=_ssl_context()) as resp:
            data = resp.read(500000)
            return {"status": resp.status, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()}
    except _urlerr.HTTPError as e:
        return {"status": e.code, "bytes": 0, "sha256": None}
    except Exception as e:
        return {"status": None, "error": str(e)}



def parser_probe_plan(base_url):
    return [
        {"id": "url-double-slash", "path": "//"},
        {"id": "url-dotdot-semicolon", "path": "/..;/"},
        {"id": "url-encoded-traversal", "path": "/%2e%2e%2f"},
        # "/\\" not "\\": a bare backslash glued to the origin
        # (https://example.com\) is parsed as part of the host and
        # DNS-fails - a built-in false positive (fullscale 2026-12-15).
        {"id": "url-backslash", "path": "/\\"},
        {"id": "url-null-byte", "path": "/%00"},
    ]


def parser_probe_url(base_url, path):
    """Join a probe path onto the base origin/path. The path always
    lands in the URL path component: a missing leading slash is
    added, never concatenated onto the host."""
    base = str(base_url).rstrip("/")
    path = str(path)
    if not path.startswith("/"):
        path = "/" + path
    return base + path


def parser_differential(baseline, result):
    """True only when both probes got a real HTTP status and they
    differ. A transport failure (DNS, connect, TLS - status None)
    is never a parser differential."""
    base_status = (baseline or {}).get("status")
    status = (result or {}).get("status")
    if base_status is None or status is None:
        return False
    return status != base_status


def _raw_probe(url, headers=None, body=None, method="GET"):
    req = _urlreq.Request(url, method=method,
                          data=body.encode() if body else None,
                          headers=headers or {})
    try:
        with _urlreq.urlopen(req, timeout=15, context=_ssl_context()) as resp:
            data = resp.read(100000)
            return {"status": resp.status, "bytes": len(data),
                    "location": resp.headers.get("Location")}
    except _urlerr.HTTPError as e:
        return {"status": e.code, "bytes": 0,
                "location": e.headers.get("Location") if e.headers
                            else None}
    except Exception as e:
        # Classify transport failures so callers never read a DNS /
        # connect error as an HTTP parser differential.
        reason = getattr(e, "reason", e)
        text = ("%s %s" % (type(reason).__name__, reason)).lower()
        if "gaierror" in text or "getaddrinfo" in text \
                or "name or service not known" in text \
                or "nodename nor servname" in text:
            kind = "dns"
        elif "timed out" in text or "timeout" in text:
            kind = "timeout"
        elif "ssl" in text or "certificate" in text:
            kind = "tls"
        else:
            kind = "transport"
        return {"status": None, "error": str(e), "errorKind": kind}



def owner_idle_seconds():
    """Windows: seconds since last owner input (politeness signal).
    Other platforms: None (unknown, schedulers must not assume idle)."""
    if platform.system() != "Windows":
        return None
    try:
        import ctypes

        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        info = LASTINPUTINFO()
        info.cbSize = ctypes.sizeof(info)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
            millis = ctypes.windll.kernel32.GetTickCount() - info.dwTime
            return max(0, millis // 1000)
    except Exception:
        return None
    return None


# --------------------------------------------------------------------------
# Room 3: heartbeat thread + real queueDepth + lane dispatcher.
# Before: one loop did heartbeat -> cron -> poll -> dispatch, so a
# 15-minute nuclei run froze heartbeat (relay read it as hung),
# froze polling, and froze every short command behind it, while
# heartbeat queueDepth was a hardcoded 0. Now:
#   * HeartbeatThread beats on its own thread whatever is running;
#   * CommandDispatcher runs short and long lanes on separate
#     worker pools, so a long job never blocks sysinfo/file/oast;
#   * handler state is measured from the actual queues: queueDepth
#     = queued + running, with per-lane depth, oldest age, current
#     command and last completed - the same shape the extension
#     heartbeat carries, so relay hung detection works for Wand.
# --------------------------------------------------------------------------
LONG_COMMAND_TYPES = {"companion_job", "companion_exec",
                      "companion_race", "companion_parser"}


def classify_command(cmd):
    """Lane for a command: 'short' must never wait behind 'long'."""
    ctype = (cmd or {}).get("type")
    params = (cmd or {}).get("params") or {}
    if ctype in LONG_COMMAND_TYPES:
        return "long"
    if ctype == "companion_tools":
        return "short" if params.get("action") in ("list", "detect") \
            else "long"
    if ctype == "companion_recon":
        return "short" if params.get("dryRun") else "long"
    if ctype == "companion_lab":
        return "short" if params.get("dryRun") else "long"
    if ctype == "companion_cron":
        return "long" if params.get("action") == "run_due" else "short"
    if ctype == "companion_proxy":
        return "long" if params.get("action") == "on" else "short"
    if ctype == "companion_otp_sms":
        # Waiting for an SMS must never block sysinfo/file/profile.
        return "long" if params.get("action") == "wait" else "short"
    return "short"


class CommandDispatcher:
    """Two-lane worker pool. submit() never blocks the poll loop;
    on_result(cmd, ok, result_or_error) runs on the worker thread
    after execution. Internal callables (cron) ride the long lane
    so their cost shows in queueDepth too."""

    def __init__(self, companion, short_workers=2, long_workers=2):
        self.companion = companion
        self._queues = {"short": _queue.Queue(),
                        "long": _queue.Queue()}
        self._lock = threading.Lock()
        self._running = {}       # id -> {id,type,lane,startedAt}
        self._queued = {}        # id -> {id,type,lane,queuedAt}
        self._last_completed_id = None
        self._last_completed_at = None
        self._seq = 0
        self._workers = []
        self._stopped = False
        for lane, count in (("short", short_workers),
                            ("long", long_workers)):
            for i in range(max(1, count)):
                worker = threading.Thread(
                    target=self._worker, args=(lane,), daemon=True,
                    name="wand-%s-%d" % (lane, i))
                worker.start()
                self._workers.append(worker)

    def submit(self, cmd, on_result=None, gate=None):
        """gate(cmd) runs on the worker just before execution; a
        False return cancels before execution (relay ack reveals a
        cancel requested while the command sat in a lane)."""
        lane = classify_command(cmd)

        def run():
            if gate is not None and not gate(cmd):
                raise ValueError("cancelled before execution")
            return self.companion.dispatch(cmd)
        return self._enqueue(lane, cmd.get("id"), cmd.get("type"),
                             run, on_result, cmd)

    def submit_callable(self, name, fn, lane="long", on_result=None):
        with self._lock:
            self._seq += 1
            cid = "internal-%s-%d" % (name, self._seq)
        return self._enqueue(lane, cid, name, fn, on_result,
                             {"id": cid, "type": name})

    def _enqueue(self, lane, cid, ctype, fn, on_result, cmd):
        # Stamp the emergency-stop generation at submit time: a
        # command queued before a stop cancels before execution,
        # one submitted after the stop runs normally (no latch).
        generation = self.companion.processes.current_generation()
        with self._lock:
            self._queued[cid] = {"id": cid, "type": ctype,
                                 "lane": lane,
                                 "queuedAt": time.time(),
                                 "generation": generation}
        self._queues[lane].put(
            (cid, ctype, fn, on_result, cmd, generation))
        return lane

    def queued_before(self, generation):
        """Queued commands stamped before `generation` - these
        will cancel before execution after an emergency stop."""
        with self._lock:
            return sum(1 for q in self._queued.values()
                       if q.get("generation", generation) < generation)

    def _worker(self, lane):
        while not self._stopped:
            try:
                cid, ctype, fn, on_result, cmd, generation = \
                    self._queues[lane].get(timeout=0.5)
            except _queue.Empty:
                continue
            with self._lock:
                self._queued.pop(cid, None)
                self._running[cid] = {"id": cid, "type": ctype,
                                      "lane": lane,
                                      "startedAt": time.time()}
            try:
                if generation != \
                        self.companion.processes.current_generation():
                    raise EmergencyStoppedError(
                        "emergency stop: cancelled before execution")
                with self.companion.processes.scope(generation):
                    result = fn()
                ok, payload = True, result
            except Exception as exc:
                ok, payload = False, str(exc)
            with self._lock:
                self._running.pop(cid, None)
                self._last_completed_id = cid
                self._last_completed_at = time.time()
            if on_result is not None:
                try:
                    on_result(cmd, ok, payload)
                except Exception:
                    pass
            self._queues[lane].task_done()

    def state(self):
        now = time.time()
        with self._lock:
            queued = list(self._queued.values())
            running = list(self._running.values())
            last_id = self._last_completed_id
            last_at = self._last_completed_at
        oldest = None
        if running:
            oldest = max(now - r["startedAt"] for r in running)
        elif queued:
            oldest = max(now - q["queuedAt"] for q in queued)
        current = max(running, key=lambda r: now - r["startedAt"]) \
            if running else None
        return {
            "queueDepth": len(queued) + len(running),
            "queuedDepth": len(queued),
            "runningCount": len(running),
            "lanes": {
                lane: {
                    "queued": sum(1 for q in queued
                                  if q["lane"] == lane),
                    "running": sum(1 for r in running
                                   if r["lane"] == lane),
                } for lane in ("short", "long")},
            "currentCommandId": current["id"] if current else None,
            "currentType": current["type"] if current else None,
            "oldestCommandAgeMs": int(oldest * 1000)
            if oldest is not None else None,
            "currentDeadlineMs": None,
            "lastCompletedId": last_id,
            "lastCompletedAt": int(last_at * 1000) if last_at else None,
            "jobsDone": self.companion.jobs_done,
            "workerUptimeMs": int(
                (now - self.companion.started_at) * 1000),
        }

    def stop(self):
        self._stopped = True


def heartbeat_payload(companion, instance):
    """Measured handler state; queueDepth is real or the relay's
    hung detection is theatre."""
    if companion.dispatcher is not None:
        handler = companion.dispatcher.state()
    else:
        handler = {"queueDepth": 0, "queuedDepth": 0,
                   "runningCount": 0, "currentCommandId": None,
                   "currentType": None, "oldestCommandAgeMs": None,
                   "currentDeadlineMs": None, "lastCompletedId": None,
                   "lastCompletedAt": None,
                   "jobsDone": companion.jobs_done,
                   "workerUptimeMs": int(
                       (time.time() - companion.started_at) * 1000)}
    return {
        "instance": instance, "kind": "companion",
        "version": VERSION, "handler": handler,
        "capabilities": {
            "companion": True, "wand": True, "os": platform.system(),
            "ownerIdleSeconds": owner_idle_seconds(),
            "profiles": sorted(companion.profiles),
            "browserProfiles": list(BROWSER_PROFILE_NAMES),
            "downloadVerify": True, "companionProxy": True,
            "otpSmsConfigured": companion.otp_sms_configured()
            if hasattr(companion, "otp_sms_configured") else False,
            "lanes": ["short", "long"],
            "locked": companion.locked(),
            "killSwitched": companion.kill_switched(),
            "activeProcesses": companion.processes.active_count(),
            "oastListener": bool(companion.oast_listener
                                 and companion.oast_listener.running),
        },
    }


class HeartbeatThread(threading.Thread):
    """Beats immediately, then every interval, on its own thread.
    A failing relay is counted, never fatal, never blocks work."""

    def __init__(self, companion, relay, interval=15, status_cb=None):
        super().__init__(daemon=True, name="wand-heartbeat")
        self.companion = companion
        self.relay = relay
        self.status_cb = status_cb
        self.interval = max(0.1, float(interval))
        self._stop_event = threading.Event()
        self.beats_sent = 0
        self.beats_failed = 0
        self.last_beat_at = None
        self.last_error = None

    def beat_once(self):
        try:
            self.relay.call(
                "/heartbeat",
                heartbeat_payload(self.companion, self.relay.instance),
                timeout=10)
            self.beats_sent += 1
            self.last_beat_at = time.time()
            self.last_error = None
            self._report(True)
            return True
        except Exception as exc:
            self.beats_failed += 1
            self.last_error = str(exc)[:200]
            self._report(False)
            return False

    def _report(self, ok):
        if self.status_cb is None:
            return
        try:
            self.status_cb(ok, self.last_error)
        except Exception:
            pass

    def run(self):
        while not self._stop_event.is_set():
            self.beat_once()
            self._stop_event.wait(self.interval)

    def stop(self):
        self._stop_event.set()



# --------------------------------------------------------------------------
# Single instance + local status file (Danny 2026-12-15: duplicate
# companions/windows, GUI claiming connected while relay saw nothing)
# --------------------------------------------------------------------------
def companion_lock_path(config_path):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-companion.lock")


def companion_status_path(config_path):
    folder = os.path.dirname(os.path.abspath(str(config_path)))
    return os.path.join(folder, ".inspecto-wand-status.json")


def acquire_single_instance(lock_path, payload=None):
    """Take an exclusive lock file; return the open handle (caller
    keeps it for process life) or None when another copy holds it.
    Works on Windows (msvcrt) and POSIX (fcntl); the lock releases
    automatically when the holding process exits, so a crashed copy
    never blocks the next start."""
    try:
        fh = open(lock_path, "a+", encoding="utf-8")
    except OSError:
        return None
    try:
        if os.name == "nt":
            import msvcrt
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    try:
        fh.seek(0)
        fh.truncate()
        fh.write(json.dumps(payload or {"pid": os.getpid()}))
        fh.flush()
    except OSError:
        pass
    return fh


def read_lock_payload(lock_path):
    try:
        with open(lock_path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def write_status_file(path, record):
    """Local heartbeat receipt the GUI reads for diagnostics. Never
    carries the token - pid/instance/relay host/last beat only."""
    try:
        tmp = str(path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def read_status_file(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def resolve_token(environ=None, registry_reader=None, os_name=None):
    """INSPECTO_TOKEN for this process, read live at startup.

    The process environment wins, but on Windows a companion started
    by Task Scheduler (or an old Run launcher) can inherit an
    environment block from before Setup ran setx - the classic
    "pasted the new token, CONNECT, still not connected" silent
    death under pythonw. Fall back to the HKCU user environment in
    the registry, which setx already updated. Never logged.
    """
    env = os.environ if environ is None else environ
    token = str(env.get("INSPECTO_TOKEN", "") or "").strip()
    if token:
        return token
    if (os_name or os.name) != "nt":
        return ""
    try:
        if registry_reader is not None:
            return str(registry_reader() or "").strip()
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Environment") as key:
            return str(winreg.QueryValueEx(
                key, "INSPECTO_TOKEN")[0] or "").strip()
    except Exception:
        return ""

# --------------------------------------------------------------------------
# Relay loop
# --------------------------------------------------------------------------
class RelayClient:
    def __init__(self, base, token, instance):
        self.base = base.rstrip("/")
        self.token = token
        self.instance = instance

    def call(self, path, body=None, timeout=30):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data,
            headers={"Content-Type": "application/json",
                     "X-Bridge-Token": self.token,
                     "X-Inspecto-Instance": self.instance,
                     "X-Inspecto-Kind": "companion",
                     "X-Inspecto-Version": VERSION},
            method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode() or "{}")


def main(argv):
    config_path = argv[1] if len(argv) > 1 else os.path.expanduser(
        "~/.inspecto-companion.json")
    status_path = companion_status_path(config_path)
    # Legacy INSPECTO-KILL: ignored and deleted on startup. There
    # is no lock latch anymore; an old file must never block (or
    # be mistaken for) anything.
    clear_legacy_lock_file(
        os.path.dirname(os.path.abspath(config_path)))
    # Single-instance FIRST, before any status receipt: a second
    # copy (e.g. new build launched while an old companion still
    # runs) must not overwrite the running companion's receipt
    # with its own pid/version - that masked exactly which build
    # was heartbeating. CONNECT kills old copies before starting
    # this one; if one still holds the lock, exit quietly and
    # leave its receipt (its version) as the evidence.
    lock_handle = acquire_single_instance(
        companion_lock_path(config_path),
        {"pid": os.getpid(), "version": VERSION,
         "startedAt": time.time()})
    if lock_handle is None:
        holder = read_lock_payload(
            companion_lock_path(config_path)) or {}
        print("Inspecto Wand companion already running (pid %s); "
              "this copy exits. Press CONNECT in Setup to replace "
              "it." % holder.get("pid"), flush=True)
        return 0

    def report_status(ok, error, instance="companion-main",
                      relay_base=""):
        # Startup receipt FIRST: under pythonw there is no console,
        # so every early death (bad config, missing token, empty
        # relay, constructor crash) must land here or the GUI can
        # only say "stale" with no cause. Never carries the token.
        write_status_file(status_path, {
            "pid": os.getpid(), "instance": instance,
            "version": VERSION,
            "relayHost": urllib.parse.urlparse(
                relay_base).netloc if relay_base else "",
            "lastBeatOk": bool(ok), "lastBeatAt": time.time(),
            "lastError": error})

    report_status(False, "starting")
    try:
        with open(config_path, encoding="utf-8") as fh:
            config = json.load(fh)
        if not isinstance(config, dict):
            raise ValueError("config is not a JSON object")
    except Exception as exc:
        report_status(False, "config load failed: %s" % exc)
        print("config load failed: %s" % exc, file=sys.stderr)
        lock_handle.close()
        return 2
    config["_configDir"] = os.path.dirname(os.path.abspath(config_path))
    instance = str(config.get("instance") or "companion-main").strip() \
        or "companion-main"
    relay_url = str(config.get("relay") or "").strip()
    token = resolve_token()
    if not token:
        report_status(False, "INSPECTO_TOKEN not found in process "
                      "env or saved user environment - paste the "
                      "token in Setup and CONNECT", instance, relay_url)
        print("INSPECTO_TOKEN env var is required", file=sys.stderr)
        lock_handle.close()
        return 2
    if not relay_url:
        report_status(False, "config relay URL is empty - run Setup "
                      "and CONNECT with your relay URL", instance)
        print("config relay URL is empty - run Setup and CONNECT "
              "with your relay URL", file=sys.stderr)
        return 2
    relay = RelayClient(relay_url, token, instance)

    def beat_status(ok, error):
        report_status(ok, error, relay.instance, relay.base)

    report_status(False, "starting", relay.instance, relay.base)

    def progress(cid, step, status, line):
        if not cid:
            return
        try:
            relay.call("/progress", {"id": cid, "step": step,
                                     "status": status, "line": line},
                       timeout=10)
        except Exception:
            pass

    try:
        companion = Companion(config, progress_cb=progress)
        dispatcher = CommandDispatcher(
            companion,
            short_workers=int(config.get("shortWorkers") or 2),
            long_workers=int(config.get("longWorkers") or 2))
        companion.dispatcher = dispatcher
        # GUI Emergency stop requests land here even when every
        # worker lane is busy with the job being stopped.
        companion.start_stop_watcher()
        heartbeat = HeartbeatThread(
            companion, relay,
            interval=int(config.get("heartbeatSec") or 15),
            status_cb=beat_status)
        heartbeat.start()
    except Exception as exc:
        beat_status(False, "companion startup crashed: %s" % exc)
        print("companion startup crashed: %s" % exc, file=sys.stderr)
        return 1
    print("Inspecto Wand %s -> %s as %s"
          % (VERSION, relay_url, relay.instance), flush=True)

    def ack_gate(cmd):
        try:
            ack = relay.call("/ack", {"id": cmd["id"]}, timeout=10)
            return not ack.get("cancelled")
        except Exception:
            return True  # ack is best-effort; result still posts

    def post_result(cmd, ok, payload):
        body = {"id": cmd["id"], "ok": ok}
        body["result" if ok else "error"] = payload
        relay.call("/result", body, timeout=30)

    last_cron_check = 0
    try:
        while True:
            try:
                # Cron rides the long lane (counted in queueDepth,
                # pressure-valve deferral applies) instead of
                # blocking the poll loop.
                if time.time() - last_cron_check > 30:
                    last_cron_check = time.time()
                    if any(companion.cron_due(e, time.time())
                           for e in list(companion.cron_entries)):
                        dispatcher.submit_callable(
                            "cron_tick", companion.cron_tick)
                polled = relay.call("/poll?wait=20", None, timeout=30)
                cmd = polled.get("command") or {}
                if not cmd.get("id"):
                    continue
                dispatcher.submit(cmd, on_result=post_result,
                                  gate=ack_gate)
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                beat_status(False, "relay loop error: %s" % exc)
                print("relay loop error: %s (retry in 5s)" % exc,
                      flush=True)
                time.sleep(5)
    except KeyboardInterrupt:
        heartbeat.stop()
        companion.stop_stop_watcher()
        dispatcher.stop()
        if companion.oast_listener is not None:
            companion.oast_listener.stop()
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
