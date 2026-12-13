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
- Kill switch file: create `KILL` next to the config to stop all exec
  until removed.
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
import glob as globmod
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request

VERSION = "3.8.5"
MAX_OUTPUT = 200_000
MAX_ARTIFACT = 2_000_000



# --------------------------------------------------------------------------
# Inspecto Wand red-team tooling (Tier 7). Extension probes, Wand executes.
# Tool profiles are their own allowlist: fixed argv templates, rate cap
# baked into argv, structured finding parsers. Scope fence is at its
# loosest setting (Danny 2026-12-13): warn-and-log by default, never
# blocks; empty scope allows everything; a provided scope list only
# adds scopeWarnings for out-of-scope targets. Blocking only with
# explicit scopeMode "strict" (params or config). Rate caps and audit
# logging stay. For Danny's authorized bounty / Tier A work only.
# --------------------------------------------------------------------------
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
            ["dnsx", "-json", "-silent", "-rl", str(rate), "-a", "-resp"] +
            sum([["-d", t] for t in targets], [])),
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
            ["dalfox", "url", targets[0], "--format", "json",
             "--silence", "--delay", str(max(1, int(1000 / max(1, rate))))]),
    },
}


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
            dirs.append(env[var].rstrip("\\/") + "\\Go\\bin")
    if env.get("LOCALAPPDATA"):
        dirs.append(env["LOCALAPPDATA"].rstrip("\\/")
                    + "\\Programs\\Go\\bin")
    return dirs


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


def refresh_process_path(env=None, registry_reader=None, sep=None,
                         home=None):
    """Merge registry PATH + go bin dirs into env["PATH"] in place.
    Returns the new PATH string. Safe on non-Windows: registry read
    is a no-op there, go bin dirs still merge."""
    env = os.environ if env is None else env
    reader = registry_reader or registry_path_entries
    try:
        extra = list(reader() or [])
    except Exception:
        extra = []
    extra += go_bin_dirs(env, home=home) + known_go_dirs(env)
    env["PATH"] = merge_path_entries(env.get("PATH", ""), extra, sep=sep)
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


def parse_tool_output(tool, stdout):
    """Structured findings from tool stdout. JSON-lines for the
    ProjectDiscovery family, one JSON object for ffuf/dalfox."""
    findings = []
    text = stdout or ""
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
        elif tool == "naabu":
            findings.append({"tool": tool, "host": item.get("host"),
                             "ip": item.get("ip"),
                             "port": item.get("port")})
        else:
            findings.append({"tool": tool, "raw": item})
        if len(findings) >= 1000:
            break
    return findings


class Companion:
    def __init__(self, config, progress_cb=None):
        self.config = config
        self.fences = [os.path.realpath(f) for f in config.get("fences") or []]
        self.profiles = config.get("profiles") or {}
        self.progress_cb = progress_cb or (lambda cid, step, status, line: None)
        self.jobs_done = 0
        self.last_job_at = None
        self.cron_entries = list(config.get("cron") or [])
        self._load_cron_file()

    # -- safety helpers ----------------------------------------------------
    def kill_switched(self):
        cfg_dir = self.config.get("_configDir") or os.path.expanduser("~")
        return os.path.exists(os.path.join(cfg_dir, "INSPECTO-KILL"))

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
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        except OSError:
            pass

    # -- execution ---------------------------------------------------------
    def run_argv(self, profile, argv, cwd=None, env=None, timeout=120):
        if self.kill_switched():
            raise ValueError("kill switch active (INSPECTO-KILL file present)")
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
            proc = subprocess.run(argv, cwd=workdir, env=full_env,
                                  capture_output=True, text=True,
                                  timeout=max(1, min(int(timeout), 3600)))
            out, err, code = proc.stdout, proc.stderr, proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = (exc.stderr or b"").decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            code, timed_out = None, True
        except FileNotFoundError:
            out, err, code, timed_out = "", "executable not found: " + argv[0], None, False
        duration = round(time.time() - started, 3)
        self.jobs_done += 1
        self.last_job_at = time.time()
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

        def finish(out):
            self.audit({"ts": time.time(), "kind": "job",
                        "profile": profile, "ok": out["ok"],
                        "stage": out.get("stage"),
                        "steps": len(params.get("steps") or []),
                        "exitCode": 0 if out["ok"] else 1,
                        "durationSec": round(time.time() - job_started, 3)})
            return out
        for i, setup in enumerate(params.get("setup") or []):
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
                "ownerIdleSeconds": owner_idle_seconds(),
                "killSwitched": self.kill_switched()}


    # -- Inspecto Wand tool manager + red-team runs ---------------------
    def _run_fixed(self, argv, timeout=60, cwd=None):
        """Run a fixed internal argv (version probes, tool runs).
        Kill switch and fence cwd still apply; argv templates come from
        TOOL_PROFILES, never from the wire."""
        if self.kill_switched():
            raise ValueError("kill switch active (INSPECTO-KILL file present)")
        workdir = cwd or (self.fences[0] if self.fences else None)
        started = time.time()
        try:
            proc = subprocess.run(argv, cwd=workdir, capture_output=True,
                                  text=True,
                                  timeout=max(1, min(int(timeout), 3600)))
            return {"exitCode": proc.returncode, "timedOut": False,
                    "stdout": proc.stdout[:MAX_OUTPUT],
                    "stderr": proc.stderr[:MAX_OUTPUT],
                    "durationSec": round(time.time() - started, 3)}
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            return {"exitCode": None, "timedOut": True,
                    "stdout": out[:MAX_OUTPUT], "stderr": "",
                    "durationSec": round(time.time() - started, 3)}
        except FileNotFoundError:
            return {"exitCode": None, "timedOut": False, "stdout": "",
                    "stderr": "executable not found: " + argv[0],
                    "durationSec": round(time.time() - started, 3)}

    def tool_detect(self, name):
        """A tool counts as installed only when its binary is found
        AND its version probe actually runs (exit 0). A stale file on
        PATH that cannot execute is reported found-but-broken, never
        as ready."""
        profile = TOOL_PROFILES[name]
        refresh_process_path()
        path = shutil.which(profile["binary"])
        version, probe_code = None, None
        if path:
            probe = self._run_fixed(profile["versionArgv"], timeout=20)
            probe_code = probe["exitCode"]
            text = (probe["stdout"] or probe["stderr"]).strip()
            version = text.splitlines()[0][:120] if text else None
        verified = bool(path) and probe_code == 0
        return {"tool": name, "installed": verified, "verified": verified,
                "found": bool(path), "path": path,
                "version": version if verified else None,
                "probeExitCode": probe_code,
                "installers": sorted(profile["install"].keys()),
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
            return {"action": action,
                    "tools": [self.tool_detect(n) for n in TOOL_PROFILES]}
        name = params.get("tool")
        if name not in TOOL_PROFILES:
            raise ValueError("unknown tool %r (known: %s)"
                             % (name, ", ".join(sorted(TOOL_PROFILES))))
        profile = TOOL_PROFILES[name]
        if action == "detect":
            return {"action": action, **self.tool_detect(name)}
        if action == "install":
            before = self.tool_detect(name)
            if before["installed"]:
                return {"action": action, "tool": name, "skipped": True,
                        "reason": "already installed and verified",
                        **before}
            refresh_process_path()
            installer = params.get("installer")
            bootstrap = []
            if not installer:
                for cand in ("winget", "choco", "go"):
                    if cand in profile["install"] and shutil.which(cand):
                        installer = cand
                        break
            if (not installer or installer == "go") \
                    and "go" in profile["install"] \
                    and not shutil.which("go"):
                # Go-only recipe and no Go: bootstrap it (winget, then
                # choco), refreshing PATH from the registry after each
                # attempt so the same session can use it immediately.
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
                if shutil.which("go"):
                    installer = "go"
            if not installer or installer not in profile["install"] \
                    or not shutil.which(installer):
                raise ValueError(
                    "no usable installer for %s (recipes: %s; bootstrap "
                    "attempts: %s)"
                    % (name, ", ".join(sorted(profile["install"])),
                       json.dumps(bootstrap) if bootstrap
                       else "none - install winget, choco or Go first"))
            argv = profile["install"][installer]
            self.progress_cb(cid, "install:%s" % name, "running",
                             installer)
            # Installs go through the setup allowlist profile when the
            # owner configured one; fixed recipe argv either way.
            if self.allowed("setup", argv):
                result = self.run_argv("setup", argv,
                                       timeout=params.get("timeout") or 900)
            else:
                result = self._run_fixed(argv,
                                         timeout=params.get("timeout") or 900)
            refresh_process_path()
            after = self.tool_detect(name)
            self.audit({"ts": time.time(), "tool": name,
                        "action": "install", "installer": installer,
                        "argvSha256": hashlib.sha256(
                            json.dumps(argv).encode()).hexdigest(),
                        "exitCode": result["exitCode"],
                        "installed": after["installed"]})
            detail = None
            if not after["installed"]:
                if not after["found"]:
                    detail = ("installer exited %s but %s is still not "
                              "on PATH after a registry refresh "
                              "(go bin dirs checked: %s)"
                              % (result["exitCode"], profile["binary"],
                                 ", ".join(go_bin_dirs())))
                else:
                    detail = ("binary found at %s but its version "
                              "probe exited %s"
                              % (after["path"], after["probeExitCode"]))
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
            if name == "ffuf" and not params.get("wordlist"):
                raise ValueError("ffuf requires params.wordlist "
                                 "(path inside the fence)")
            rate = int(params.get("ratePerSec") or profile["rateDefault"])
            rate = max(1, min(rate, profile["rateMax"]))
            argv = profile["argv"](targets, rate)
            if name == "ffuf":
                wordlist = self.require_fence(params["wordlist"])
                argv = argv + ["-w", wordlist]
            for extra in params.get("extraArgs") or []:
                raise ValueError(
                    "extraArgs are not accepted; tool argv is a fixed "
                    "profile template (got %r)" % (extra,))
            self.progress_cb(cid, "tool:%s" % name, "running",
                             ", ".join(targets)[:200])
            result = self._run_fixed(
                argv, timeout=params.get("timeout") or profile["timeout"])
            findings = parse_tool_output(name, result["stdout"])
            argv_hash = hashlib.sha256(
                json.dumps(argv).encode()).hexdigest()
            self.audit({"ts": time.time(), "tool": name,
                        "action": "run", "targets": targets,
                        "scope": scope, "ratePerSec": rate,
                        "argvSha256": argv_hash,
                        "exitCode": result["exitCode"],
                        "findingCount": len(findings)})
            self.jobs_done += 1
            self.last_job_at = time.time()
            out = {"action": action, "tool": name, "targets": targets,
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


    # -- Tier 10 phase 6: recon preset event-graph chain ----------------
    RECON_MODULES = {
        "subfinder": {"watched": ["DOMAIN"], "produced": ["SUBDOMAIN"]},
        "dnsx": {"watched": ["SUBDOMAIN", "DOMAIN"], "produced": ["DNS_RECORD"]},
        "httpx": {"watched": ["SUBDOMAIN", "DOMAIN"], "produced": ["URL", "TECH"]},
        "katana": {"watched": ["URL"], "produced": ["URL", "WEB_PARAMETER"]},
        "nuclei": {"watched": ["URL"], "produced": ["FINDING"]},
        "naabu": {"watched": ["DOMAIN", "SUBDOMAIN"], "produced": ["PORT"]},
    }
    RECON_PRESETS = {"light": ["subfinder", "httpx"],
                     "standard": ["subfinder", "dnsx", "httpx", "katana"],
                     "deep": ["subfinder", "dnsx", "naabu", "httpx", "katana", "nuclei"]}
    ANTI_LOGOUT = ("logout", "signout", "sign-out", "/auth/logout")

    def cmd_recon(self, params, cid=None):
        preset = params.get("preset") or "standard"
        if preset not in self.RECON_PRESETS:
            raise ValueError("preset must be light, standard or deep")
        targets = params.get("targets") or ([params["target"]] if params.get("target") else [])
        if not targets:
            raise ValueError("params.targets is required")
        # integrity gate (phase 4 mirror)
        for t in targets:
            if "..." in str(t) or "\u2026" in str(t) or " " in str(t):
                raise ValueError("integrity gate: truncated/malformed target %r" % t)
        budget = max(1, min(5000, int(params.get("eventBudget") or 500)))
        chain = self.RECON_PRESETS[preset]
        plan = [{"tool": t, **self.RECON_MODULES[t]} for t in chain]
        if params.get("dryRun") or params.get("showResolved"):
            return {"preset": preset, "dryRun": True, "plan": plan,
                    "eventBudget": budget, "targets": targets}
        warnings = self.scope_check(params, targets)
        events, current, spent = [], list(targets), 0
        for tool in chain:
            if spent >= budget or not current:
                break
            run_targets = [t for t in current
                           if not any(a in str(t).lower() for a in self.ANTI_LOGOUT)][:budget - spent]
            if not run_targets:
                continue
            try:
                out = self.cmd_tools({"action": "run", "tool": tool,
                                      "targets": run_targets,
                                      "scope": params.get("scope"),
                                      "scopeConfig": params.get("scopeConfig"),
                                      "ratePerSec": params.get("ratePerSec")}, cid=cid)
            except Exception as exc:
                events.append({"tool": tool, "error": str(exc)[:300]})
                continue
            findings = out.get("findings") or []
            spent += max(1, len(findings))
            events.append({"tool": tool, "findingCount": len(findings),
                           "findings": findings[:100]})
            nxt = []
            for f in findings:
                for k in ("host", "url", "input", "matched-at", "domain"):
                    if isinstance(f, dict) and f.get(k):
                        nxt.append(str(f[k])); break
            current = list(dict.fromkeys(nxt))[:budget]
        findings_total = sum(e.get("findingCount") or 0 for e in events)
        self.audit({"ts": time.time(), "kind": "recon", "preset": preset,
                    "eventBudget": budget, "spent": spent,
                    "findingCount": findings_total,
                    "toolsRun": [e["tool"] for e in events],
                    "exitCode": 0})
        self.jobs_done += 1
        self.last_job_at = time.time()
        return {"preset": preset, "plan": plan, "events": events,
                "eventBudget": budget, "spent": spent,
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

    def cron_tick(self, now=None):
        now = now or time.time()
        ran = []
        for entry in self.cron_entries:
            if not self.cron_due(entry, now):
                continue
            entry["lastRunAt"] = now
            try:
                if entry.get("tool"):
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
                entry["lastResult"] = {"at": now, "ok": True, **summary}
            except Exception as exc:
                entry["lastResult"] = {"at": now, "ok": False,
                                       "error": str(exc)}
            ran.append(entry.get("name"))
        if ran:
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
            if not entry.get("argv") and not entry.get("tool"):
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
            return {"action": action, "ran": self.cron_tick()}
        raise ValueError("companion_cron action must be list, add, "
                         "remove, enable, disable or run_due")

    def cmd_oast(self, params, _cid=None):
        action = params.get("action", "list")
        registry = load_oast(self.config)
        probes = registry.setdefault("probes", {})
        if action == "register":
            target = params.get("target")
            scope_warnings = self.scope_check(
                params, [target] if target else [])
            domain = params.get("domain") or self.config.get("oastDomain")
            if not domain:
                raise ValueError(
                    "oast register requires params.domain or config "
                    "oastDomain (Danny's callback domain)")
            corr = params.get("correlationId") or _secrets.token_hex(6)
            host = corr + "." + str(domain).strip(".")
            probe = {
                "correlationId": corr, "lane": params.get("lane"),
                "probeId": params.get("probeId"), "target": target,
                "registeredAt": int(time.time()),
                "payloads": {
                    "dns": host,
                    "http": "https://" + host + "/",
                    "smtp": "probe@" + host,
                },
            }
            probes[corr] = probe
            save_oast(self.config, registry)
            self.audit({"kind": "oast_register", "correlationId": corr,
                                    "lane": probe["lane"],
                                    "targetHost": target_host(target or "")})
            return {"action": action, "probe": probe,
                    "scopeWarnings": scope_warnings}
        if action == "list":
            return {"action": action, "probes": list(probes.values())}
        if action == "poll":
            lines = params.get("interactions") or []
            log_file = params.get("logFile")
            if log_file:
                path = self.require_fence(log_file)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    lines = fh.read().splitlines()
            interactions = parse_oast_interactions(lines)
            hits = correlate_oast(interactions, probes)
            self.audit({"kind": "oast_poll", "interactions": len(hits),
                                "correlated": sum(1 for h in hits
                                                  if h["correlated"])})
            return {"action": action, "hits": hits,
                    "correlated": [h for h in hits if h["correlated"]],
                    "note": "callback infrastructure is Danny's; scope "
                            "is warn-and-log unless strict"}
        if action == "detect":
            return self.cmd_tools({"action": "detect",
                              "tool": "interactsh-client"})
        raise ValueError("companion_oast action must be register, list, "
                         "poll or detect")
    def cmd_race(self, params, _cid=None):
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
        before = _state_snapshot(state_url, headers)
        try:
            import h2  # noqa: F401
            h2_available = True
        except Exception:
            h2_available = False
        barrier = _threading.Barrier(count)
        results = [None] * count
        started = [time.perf_counter()]
        threads = [_threading.Thread(
            target=_race_request,
            args=(url, method, headers, body, barrier, results, i, started))
            for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        after = _state_snapshot(state_url, headers)
        done = [r for r in results if r]
        statuses = {}
        for r in done:
            statuses[str(r["status"])] = statuses.get(str(r["status"]), 0) + 1
        offsets = [r["startOffsetMs"] for r in done]
        durations = [r["durationMs"] for r in done]
        self.audit({"kind": "race_run", "host": target_host(url), "count": count,
                           "statuses": statuses})
        return {
            "scopeWarnings": scope_warnings,
            "method": "parallel-burst-barrier-release",
            "h2Available": h2_available,
            "singlePacket": False,
            "note": "barrier-released parallel burst; true HTTP/2 "
                    "single-packet framing is not claimed" +
                    ("" if h2_available else " (h2 module absent)"),
            "count": count, "statuses": statuses,
            "startSpreadMs": round(max(offsets) - min(offsets), 2)
                             if offsets else None,
            "durationMedianMs": round(_statistics.median(durations), 2)
                                if durations else None,
            "stateBefore": before, "stateAfter": after,
            "stateChanged": bool(before and after and
                                 before.get("sha256") != after.get("sha256")),
            "results": done,
        }
    def cmd_parser(self, params, _cid=None):
        base_url = params.get("baseUrl") or params.get("url")
        if not base_url:
            raise ValueError("companion_parser requires params.baseUrl")
        scope_warnings = self.scope_check(
            params, [base_url, params.get("jsonEndpoint")])
        baseline = _raw_probe(base_url)
        results = []
        for probe in parser_probe_plan(base_url):
            url = str(base_url).rstrip("/") + probe["path"]
            result = _raw_probe(url)
            results.append({**probe, "url": url, **result,
                            "differential": result.get("status") !=
                                            baseline.get("status"),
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
                            "differential": charset.get("status") !=
                                            dup.get("status"),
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
                    "companion_recon": self.cmd_recon}
        handler = handlers.get(cmd.get("type"))
        if not handler:
            raise ValueError("unknown companion command: " + str(cmd.get("type")))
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
    "argv": lambda targets, rate: ["interactsh-client", "-json"],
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
    base = str(base_url).rstrip("/")
    return [
        {"id": "url-double-slash", "path": "//"},
        {"id": "url-dotdot-semicolon", "path": "/..;/"},
        {"id": "url-encoded-traversal", "path": "/%2e%2e%2f"},
        {"id": "url-backslash", "path": "\\"},
        {"id": "url-null-byte", "path": "/%00"},
    ]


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
        return {"status": None, "error": str(e)}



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
    with open(config_path, encoding="utf-8") as fh:
        config = json.load(fh)
    config["_configDir"] = os.path.dirname(os.path.abspath(config_path))
    token = os.environ.get("INSPECTO_TOKEN")
    if not token:
        print("INSPECTO_TOKEN env var is required", file=sys.stderr)
        return 2
    relay = RelayClient(config["relay"], token,
                        config.get("instance") or "companion-main")

    def progress(cid, step, status, line):
        if not cid:
            return
        try:
            relay.call("/progress", {"id": cid, "step": step,
                                     "status": status, "line": line},
                       timeout=10)
        except Exception:
            pass

    companion = Companion(config, progress_cb=progress)
    print("Inspecto Wand %s -> %s as %s"
          % (VERSION, config["relay"], relay.instance), flush=True)
    last_heartbeat = 0
    while True:
        try:
            if time.time() - last_heartbeat > 15:
                relay.call("/heartbeat", {
                    "instance": relay.instance, "kind": "companion",
                    "version": VERSION,
                    "handler": {"queueDepth": 0,
                                "lastCompletedId": None,
                                "jobsDone": companion.jobs_done},
                    "capabilities": {"companion": True, "wand": True,
                                     "os": platform.system(),
                                     "ownerIdleSeconds": owner_idle_seconds(),
                                     "profiles": sorted(companion.profiles)},
                }, timeout=10)
                last_heartbeat = time.time()
            companion.cron_tick()
            polled = relay.call("/poll?wait=20", None, timeout=30)
            cmd = polled.get("command") or {}
            if not cmd.get("id"):
                continue
            ack = relay.call("/ack", {"id": cmd["id"]}, timeout=10)
            if ack.get("cancelled"):
                relay.call("/result", {"id": cmd["id"], "ok": False,
                                       "error": "cancelled before execution"},
                           timeout=10)
                continue
            try:
                result = companion.dispatch(cmd)
                relay.call("/result", {"id": cmd["id"], "ok": True,
                                       "result": result}, timeout=30)
            except Exception as exc:  # honest failure, never crash the loop
                relay.call("/result", {"id": cmd["id"], "ok": False,
                                       "error": str(exc)}, timeout=30)
        except KeyboardInterrupt:
            return 0
        except Exception as exc:
            print("relay loop error: %s (retry in 5s)" % exc, flush=True)
            time.sleep(5)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
