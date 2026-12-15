#!/usr/bin/env python3
"""Inspecto Wand self-install + monitoring helpers (stdlib only).

Pure, testable logic used by the setup/monitor GUI:
- detect red-team + reverse-engineering tools, install the missing
  ones through winget/choco/pip/go recipes from TOOL_PROFILES, only
  with explicit owner consent (detect/note-only RE tools have no
  recipe and report no-installer with their note, never a guess);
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

RE tools (Danny log 2026-12-14): ghidra has no winget package,
radare2/apktool/wabt were choco-only, jadx winget only aliases the
GUI, floss pip needs MSVC, yara winget alias was invisible in-session,
binwalk pip --user lands in Python Scripts off PATH. Profiles with a
"prebuilt" spec therefore install the OFFICIAL GitHub release archive
first (whole archive into ~/.inspecto-wand/tools/<tool>/, apktool jar
gets a java wrapper), package managers are ordered fallbacks, and
probe resolution searches WinGet Links + WinGet Packages recursive +
Python user/system Scripts + the Wand tools dir. Every route is only
"installed" after the version probe runs on the resolved path.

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
import re
import threading
import time

from inspecto_companion import (EmergencyStoppedError,
                                GO_BOOTSTRAP_RECIPES, INSTALLER_ORDER,
                                TOOL_PROFILES, executable_argv,
                                find_java_home, go_bin_dirs,
                                installer_available, parse_java_major,
                                probe_ok, profile_installers,
                                python_scripts_dirs,
                                refresh_process_path,
                                resolve_tool_candidates,
                                hidden_process_kwargs,
                                shared_process_registry,
                                terminate_process_tree,
                                tracked_popen,
                                tool_probe_argv, wand_tools_dir,
                                winget_link_dirs, winget_package_dirs)

# Tools the GUI offers for one-click self-install, in display order.
# RE tools with a real recipe join the list; detect/note-only RE
# profiles (detect-it-easy, r2ghidra, mobsf, binary-ninja,
# ghidramcp, cutter, imhex) stay profile-only - the Tools tab
# scrolls, so the longer list needs no window growth.
GUI_TOOLS = ["nuclei", "httpx", "subfinder", "katana", "ffuf", "dalfox",
             "naabu", "interactsh-client", "dnsx", "gau", "waybackurls",
             "hakrawler", "tlsx", "cdncheck", "asnmap",
             "ghidra", "rizin", "radare2", "jadx", "apktool",
             "frida-tools", "objection", "binwalk", "floss", "capa",
             "yara", "wabt", "upx"]

# Back-compat name: the winget Go bootstrap argv.
GO_BOOTSTRAP = dict(GO_BOOTSTRAP_RECIPES)["winget"]


def detect_tool(name, which=shutil.which, env=None, home=None):
    """Cheap presence check (resolution only, no probe): PATH,
    WinGet Links, Python Scripts, recursive WinGet Packages /
    Wand tools. Presence alone never means installed - see
    probe_tool."""
    profile = TOOL_PROFILES[name]
    candidates = resolve_tool_candidates(
        name, which=which, env=env, home=home)
    path = candidates[0] if candidates else None
    return {"tool": name, "binary": profile["binary"],
            "installed": bool(path), "found": bool(path), "path": path,
            "installers": profile_installers(profile),
            "category": profile.get("category"),
            "note": profile.get("note"),
            "noteOnly": bool(profile.get("noteOnly")),
            "rateDefault": profile.get("rateDefault"),
            "rateMax": profile.get("rateMax")}


def probe_tool(name, which=shutil.which, probe_runner=None,
               env=None, home=None):
    """Presence + proof the binary runs. Candidates from
    resolve_tool_candidates are probed in order (go/bin first, so a
    same-name Python CLI cannot shadow the real tool; then PATH,
    WinGet Links, Python Scripts, recursive WinGet Packages /
    Wand tools, aliases like yara64 included, GUI names like
    jadx-gui never counted). Verified only when a probe actually
    runs and probe_ok passes; a found-but-broken binary is
    reported found, never installed."""
    profile = TOOL_PROFILES[name]
    candidates = resolve_tool_candidates(
        name, which=which, env=env, home=home)
    result = {"tool": name, "binary": profile["binary"],
              "found": False, "path": None, "verified": False,
              "installed": False, "version": None,
              "probeExitCode": None,
              "installers": profile_installers(profile),
              "category": profile.get("category"),
              "note": profile.get("note"),
              "noteOnly": bool(profile.get("noteOnly")),
              "rateDefault": profile.get("rateDefault"),
              "rateMax": profile.get("rateMax")}
    runner = probe_runner or default_runner
    probed = []
    searched_recursive = not candidates
    while True:
        for cand in candidates:
            if cand in probed:
                continue
            probed.append(cand)
            rc, output = runner(
                tool_probe_argv(profile, cand, which=which),
                timeout=20)
            if result["path"] is None:
                result["found"] = True
                result["path"] = cand
                result["probeExitCode"] = rc
                result["probeOutput"] = str(output or "")[-400:]
            if probe_ok(profile, rc, output):
                result["found"] = True
                result["path"] = cand
                result["probeExitCode"] = rc
                result["verified"] = True
                result["installed"] = True
                result["version"] = clean_version(output, name)
                return result
        if searched_recursive:
            return result
        searched_recursive = True
        candidates = resolve_tool_candidates(
            name, which=which, env=env, home=home,
            include_recursive=True)
        if not any(c not in probed for c in candidates):
            return result


_ANSI = re.compile(r"\x1b\[[0-9;]*m|\[[0-9;]*m")


def clean_version(output, name=None):
    """Strip ANSI/control codes, pick the line carrying a version.
    Launcher warnings (Ghidra's JAVA_HOME unsupported line, whose
    embedded JDK path version used to become the "version") and
    tracebacks never count."""
    text = _ANSI.sub("", str(output or ""))
    lines = [ln.strip(" \t_") for ln in text.splitlines()
             if ln.strip(" \t_")
             and "unsupported java version" not in ln.lower()
             and not ln.lower().startswith(
                 ("warning: java_home", "traceback",
                  "modulenotfounderror"))]
    for ln in lines:
        if re.search(r"v?\d+\.\d+", ln):
            return ln[:120]
    if name == "ghidra":
        return "Ghidra analyzeHeadless"
    return lines[0][:120] if lines else None


# Official prebuilt release fallback (Defender blocks some go module
# zips, e.g. goimpacket, killing go install for nuclei/interactsh).
# Legacy single-exe Go tools: repo only, exe lands in ~/go/bin.
PREBUILT = {
    "nuclei": "projectdiscovery/nuclei",
    "httpx": "projectdiscovery/httpx",
    "interactsh-client": "projectdiscovery/interactsh",
    "dnsx": "projectdiscovery/dnsx",
    "tlsx": "projectdiscovery/tlsx",
    "cdncheck": "projectdiscovery/cdncheck",
    "asnmap": "projectdiscovery/asnmap",
    "subfinder": "projectdiscovery/subfinder",
    "katana": "projectdiscovery/katana",
    "naabu": "projectdiscovery/naabu",
}


def prebuilt_spec(name):
    """Prebuilt spec for a tool: the profile's official-release
    spec (RE tools) or the legacy Go-tool repo mapping, else None."""
    profile = TOOL_PROFILES.get(name) or {}
    if profile.get("prebuilt"):
        return dict(profile["prebuilt"])
    if name in PREBUILT:
        return {"repo": PREBUILT[name], "legacyGoBin": True}
    return None


def has_prebuilt(name):
    return prebuilt_spec(name) is not None


def _asset_pattern(spec, system, arch):
    system = str(system or "").lower()
    arch = str(arch or "").lower()
    arm = "arm" in arch or "aarch64" in arch
    if spec.get("asset"):
        return spec["asset"]
    if system.startswith("win"):
        if arm and spec.get("assetWindowsArm64"):
            return spec["assetWindowsArm64"]
        return spec.get("assetWindows")
    if system.startswith("darwin") or system.startswith("mac"):
        return spec.get("assetDarwin")
    return spec.get("assetLinux")


def select_prebuilt_asset(name, assets, system=None, arch=None):
    """Pick the official release asset for this OS/arch from an
    assets list of dicts (or bare names). Pattern-anchored, so
    jadx-1.5.7.zip wins over jadx-gui-*, radare2-*-w64.zip over
    w32/w64-arm64/r2blob, wabt-*-windows-x64.tar.gz over its
    .sha256 sibling. Returns the asset entry or None."""
    import platform
    spec = prebuilt_spec(name)
    if not spec:
        return None
    system = system or platform.system()
    arch = arch or platform.machine()
    entries = [{"name": a} if isinstance(a, str) else a
               for a in (assets or [])]
    if spec.get("legacyGoBin"):
        osname = "windows" if str(system).lower().startswith("win") \
            else str(system).lower()
        for entry in entries:
            n = entry["name"].lower()
            if osname in n and "amd64" in n and n.endswith(".zip"):
                return entry
        return None
    pattern = _asset_pattern(spec, system, arch)
    if not pattern:
        return None
    for entry in entries:
        if re.match(pattern, entry["name"]):
            return entry
    return None


def _download_to(url, dest, log=lambda m: None):
    """Stream a release asset to disk (Ghidra's zip is hundreds of
    MB - never hold it in RAM)."""
    import urllib.request
    req = urllib.request.Request(
        url, headers={"User-Agent": "inspecto-wand"})
    done = 0
    with urllib.request.urlopen(req, timeout=300) as resp, \
            open(dest, "wb") as fh:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            fh.write(chunk)
            done += len(chunk)
            if done >= 32 * 1024 * 1024 and \
                    done % (32 * 1024 * 1024) < 1024 * 256:
                log("downloaded %d MB" % (done // (1024 * 1024)))


def _fetch_latest_release(repo):
    import urllib.request
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/releases/latest" % repo,
        headers={"User-Agent": "inspecto-wand"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def _verify_checksum(archive_path, asset_name, assets, staging,
                     downloader, log):
    """Verify against a sibling .sha256 asset or checksums.txt
    when the release ships one. Returns (ok, detail); no checksum
    asset is ok (not every official release publishes one), a
    mismatch is a hard failure."""
    import hashlib
    by_name = {a["name"]: a for a in assets}
    checksum_asset = by_name.get(asset_name + ".sha256") \
        or by_name.get("checksums.txt")
    if not checksum_asset:
        return True, None
    dest = os.path.join(staging, "checksum.txt")
    downloader(checksum_asset["browser_download_url"], dest, log)
    with open(dest, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    expected = None
    for line in text.splitlines():
        match = re.search(r"\b([0-9a-fA-F]{64})\b", line)
        if match and (asset_name in line
                      or checksum_asset["name"].endswith(".sha256")):
            expected = match.group(1).lower()
            break
    if not expected:
        return True, None
    digest = hashlib.sha256()
    with open(archive_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 256), b""):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        return False, ("checksum mismatch for %s (expected %s, "
                       "got %s) - refusing to install"
                       % (asset_name, expected, digest.hexdigest()))
    log("checksum verified for %s" % asset_name)
    return True, None


def _safe_extract(archive_path, dest_dir):
    """Extract a zip/tar archive under dest_dir, refusing members
    that would escape it (path traversal) and non-regular tar
    members (links/devices)."""
    import tarfile, zipfile
    os.makedirs(dest_dir, exist_ok=True)
    root = os.path.realpath(dest_dir)

    def target(member_name):
        path = os.path.realpath(os.path.join(root, member_name))
        if path != root and not path.startswith(root + os.sep):
            raise ValueError("archive member escapes destination: "
                             + member_name)
        return path

    lower = archive_path.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path) as zf:
            for member in zf.infolist():
                path = target(member.filename)
                if member.is_dir():
                    os.makedirs(path, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with zf.open(member) as src, open(path, "wb") as fh:
                    shutil.copyfileobj(src, fh)
    elif lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar")):
        with tarfile.open(archive_path) as tf:
            for member in tf.getmembers():
                path = target(member.name)
                if member.isdir():
                    os.makedirs(path, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                os.makedirs(os.path.dirname(path), exist_ok=True)
                src = tf.extractfile(member)
                with open(path, "wb") as fh:
                    shutil.copyfileobj(src, fh)
    else:
        raise ValueError("unsupported archive type: "
                         + os.path.basename(archive_path))


def _find_binary_in_tree(root, profile, windows):
    """Best CLI binary inside an extracted tree: primary name over
    aliases, .exe over .bat on Windows, shallow over deep. GUI
    names (jadx-gui) are not candidates, by construction."""
    from inspecto_companion import tool_binary_names
    wanted = {}
    for rank, binary in enumerate(tool_binary_names(profile)):
        exts = (".exe", ".bat", ".cmd", "") if windows \
            else ("", ".exe", ".bat", ".cmd")
        for ext_rank, ext in enumerate(exts):
            wanted.setdefault((binary + ext).lower(),
                              (rank, ext_rank))
    found = []
    root_depth = root.rstrip("\\/").count(os.sep)
    for dirpath, _dirnames, filenames in os.walk(root):
        depth = dirpath.rstrip("\\/").count(os.sep) - root_depth
        for filename in filenames:
            rank = wanted.get(filename.lower())
            if rank is not None:
                found.append((rank[0], rank[1], depth,
                              os.path.join(dirpath, filename)))
    if not found:
        return None
    return sorted(found)[0][3]


def install_prebuilt(name, log=lambda m: None, home=None,
                     system=None, arch=None, release_fetcher=None,
                     downloader=None, which=None):
    """Install from the OFFICIAL GitHub release archive.

    RE tools: the whole archive is extracted to
    ~/.inspecto-wand/tools/<tool>/ (sibling DLLs/jars/support dirs
    kept - ghidra, jadx and radare2 all need them); apktool's bare
    jar gets an apktool.bat/apktool wrapper running java -jar.
    Legacy Go tools keep the single-exe-into-~/go/bin behavior.
    The archive is staged, checksum-verified when the release
    ships a checksum, and only swapped into place after the CLI
    binary is found inside it. Returns (ok, detail) where detail
    is the resolved binary path on success - callers still probe
    it before claiming installed."""
    import platform
    # Emergency stop: a scoped batch that predates a stop does not
    # even start the download.
    try:
        shared_process_registry().check_not_stopped()
    except EmergencyStoppedError:
        return False, "emergency stop: cancelled by owner"
    spec = prebuilt_spec(name)
    if not spec:
        return False, "no prebuilt route for " + name
    profile = TOOL_PROFILES[name]
    system = system or platform.system()
    arch = arch or platform.machine()
    windows = str(system).lower().startswith("win")
    downloader = downloader or _download_to
    which = which or shutil.which
    home = home or os.path.expanduser("~")
    try:
        release = release_fetcher(spec["repo"]) if release_fetcher \
            else _fetch_latest_release(spec["repo"])
        assets = release.get("assets", []) \
            if isinstance(release, dict) else []
        asset = select_prebuilt_asset(name, assets, system=system,
                                      arch=arch)
        if not asset:
            names = ", ".join(a["name"] for a in assets) or "none"
            return False, ("no official %s prebuilt asset for %s/%s "
                           "in latest %s release (assets: %s)"
                           % (name, system, arch, spec["repo"],
                              names))
        log("downloading official prebuilt %s" % asset["name"])
        tools_dir = wand_tools_dir(home=home)
        os.makedirs(tools_dir, exist_ok=True)
        staging = os.path.join(
            tools_dir, ".staging-%s-%d" % (name, os.getpid()))
        if os.path.isdir(staging):
            shutil.rmtree(staging)
        os.makedirs(staging)
        try:
            archive_path = os.path.join(staging, asset["name"])
            downloader(asset["browser_download_url"], archive_path,
                       log)
            # Stop landed during the download: do not extract or
            # swap anything into place.
            try:
                shared_process_registry().check_not_stopped()
            except EmergencyStoppedError:
                return False, "emergency stop: cancelled by owner"
            ok, detail = _verify_checksum(
                archive_path, asset["name"], assets, staging,
                downloader, log)
            if not ok:
                return False, detail
            if spec.get("legacyGoBin"):
                binary = profile["binary"] \
                    + (".exe" if windows else "")
                tree = os.path.join(staging, "tree")
                _safe_extract(archive_path, tree)
                found = _find_binary_in_tree(tree, profile, windows)
                if not found:
                    return False, "zip has no " + binary
                dest_dir = os.path.join(home, "go", "bin")
                os.makedirs(dest_dir, exist_ok=True)
                dest = os.path.join(dest_dir, binary)
                shutil.copyfile(found, dest)
                if not windows:
                    os.chmod(dest, 0o755)
                return True, dest
            tree = os.path.join(staging, "tree")
            os.makedirs(tree)
            if spec.get("jarWrapper"):
                jar_dest = os.path.join(tree, name + ".jar")
                shutil.copyfile(archive_path, jar_dest)
                if windows:
                    wrapper = os.path.join(tree, name + ".bat")
                    with open(wrapper, "w", newline="") as fh:
                        fh.write("@echo off\r\n"
                                 "java -jar \"%~dp0" + name
                                 + ".jar\" %*\r\n")
                else:
                    wrapper = os.path.join(tree, name)
                    with open(wrapper, "w", newline="") as fh:
                        fh.write("#!/bin/sh\n"
                                 "exec java -jar \"$(dirname "
                                 "\"$0\")/" + name + ".jar\" "
                                 "\"$@\"\n")
                    os.chmod(wrapper, 0o755)
            else:
                _safe_extract(archive_path, tree)
            found = _find_binary_in_tree(tree, profile, windows)
            if not found:
                return False, ("official archive %s contains no %s "
                               "CLI binary (aliases checked: %s)"
                               % (asset["name"], profile["binary"],
                                  ", ".join(
                                      profile.get("aliases")
                                      or ["none"])))
            relative = os.path.relpath(found, tree)
            dest_dir = os.path.join(tools_dir, name)
            # Swap, never delete-then-hope: keep the old tree until
            # the new one is in place (a locked file on Windows
            # must not leave a half-deleted install behind).
            backup = os.path.join(
                tools_dir, ".old-%s-%d" % (name, os.getpid()))
            if os.path.isdir(backup):
                shutil.rmtree(backup, ignore_errors=True)
            had_old = os.path.isdir(dest_dir)
            if had_old:
                os.rename(dest_dir, backup)
            try:
                os.rename(tree, dest_dir)
            except OSError:
                if had_old and not os.path.isdir(dest_dir):
                    os.rename(backup, dest_dir)
                raise
            if had_old:
                shutil.rmtree(backup, ignore_errors=True)
            dest = os.path.join(dest_dir, relative)
            if not windows:
                try:
                    os.chmod(dest, 0o755)
                except OSError:
                    pass
            if spec.get("needsJava") and not which("java"):
                return True, (
                    "%s (warning: java not on PATH - %s needs %s; "
                    "the version probe will fail until a JDK is "
                    "installed)" % (dest, name, spec["needsJava"]))
            return True, dest
        finally:
            if os.path.isdir(staging):
                shutil.rmtree(staging, ignore_errors=True)
    except Exception as exc:
        return False, "prebuilt download failed: %s" % exc


def choose_installer(name, which=shutil.which):
    """First usable installer route for a tool: official prebuilt
    archive when the profile has one (or a legacy PREBUILT repo),
    then winget, choco, pip, go. pip counts as usable when python
    is on PATH (recipe runs python -m pip). Detect-only profiles
    return None. ensure_tools tries every usable route in this
    order until one verifies, not just the first."""
    if has_prebuilt(name):
        return "prebuilt"
    recipes = TOOL_PROFILES[name]["install"]
    for cand in INSTALLER_ORDER:
        if cand in recipes and installer_available(cand, which):
            return cand
    return None


def installer_routes(name, which=shutil.which):
    """Every usable route in attempt order: prebuilt, then the
    available package-manager recipes."""
    routes = []
    if has_prebuilt(name):
        routes.append("prebuilt")
    recipes = TOOL_PROFILES[name]["install"]
    routes += [cand for cand in INSTALLER_ORDER
               if cand in recipes
               and installer_available(cand, which)]
    return routes


def default_runner(argv, timeout=900, on_line=None):
    """Run an installer argv, streaming output lines to on_line as they
    arrive. Returns (returncode, output tail). Returncode is None when
    the executable is missing or the run timed out."""
    registry = shared_process_registry()
    try:
        # .bat/.cmd launchers (jadx.bat, analyzeHeadless.bat)
        # cannot be started by CreateProcess directly on Windows.
        # Registered so Emergency stop (GUI or companion) terminates
        # the installer tree; a scope that predates a stop refuses
        # to spawn at all.
        proc, entry = tracked_popen(
            executable_argv(argv), registry=registry, kind="install",
            label=str(argv[0]), stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace",
            bufsize=1)
    except EmergencyStoppedError:
        return None, "emergency stop: cancelled by owner"
    except FileNotFoundError:
        return None, "executable not found: " + argv[0]
    except OSError as exc:
        return None, "could not start %s: %s" % (argv[0], exc)
    timed_out = []

    def kill():
        timed_out.append(True)
        terminate_process_tree(proc, grace_sec=2.0)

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
        registry.unregister(entry)
        if proc.stdout:
            proc.stdout.close()
    if entry["stopRequested"]:
        return None, "emergency stop: installer stopped by owner"
    joined = "\n".join(lines).strip()
    # Keep head + tail: probe verdicts look for the "Usage of" header
    # at the top of long help output, installer details want the end.
    tail = joined if len(joined) <= 1500 else \
        joined[:500] + "\n...\n" + joined[-1000:]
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


JDK_WINGET_ID = "EclipseAdoptium.Temurin.25.JDK"


def java_status(runner=default_runner, which=shutil.which,
                env=None, home=None, min_major=25):
    """{'major', 'path', 'output'} for the java Ghidra would get:
    a JDK 25+ home on disk first, else JAVA_HOME, else PATH."""
    env = os.environ if env is None else env
    candidates = []
    jdk = find_java_home(min_major, env=env, home=home)
    if jdk:
        candidates.append(os.path.join(jdk, "bin", "java"))
    if env.get("JAVA_HOME"):
        candidates.append(os.path.join(env["JAVA_HOME"], "bin",
                                       "java"))
    if which("java"):
        candidates.append(which("java"))
    for cand in candidates:
        rc, output = _call_runner(runner, [cand, "-version"],
                                  lambda line: None)
        major = parse_java_major(output)
        if major is not None:
            return {"major": major, "path": cand,
                    "output": str(output or "")[-300:]}
    return {"major": None, "path": candidates[0] if candidates
            else None, "output": ""}


def install_jdk_prebuilt(home=None, log=lambda m: None,
                         downloader=None, system=None, arch=None,
                         major=25):
    """Temurin JDK from the official Adoptium API into
    ~/.inspecto-wand/tools/jdk-<major> (no admin, no winget)."""
    import platform
    system = str(system or platform.system()).lower()
    arch = str(arch or platform.machine()).lower()
    osname = "windows" if system.startswith("win") else \
        "mac" if system.startswith(("darwin", "mac")) else "linux"
    cpu = "aarch64" if ("arm" in arch or "aarch64" in arch) \
        else "x64"
    url = ("https://api.adoptium.net/v3/binary/latest/%d/ga/"
           % major +
           "%s/%s/jdk/hotspot/normal/eclipse" % (osname, cpu))
    home = home or os.path.expanduser("~")
    downloader = downloader or _download_to
    tools_dir = wand_tools_dir(home=home)
    os.makedirs(tools_dir, exist_ok=True)
    staging = os.path.join(tools_dir,
                           ".staging-jdk-%d" % os.getpid())
    if os.path.isdir(staging):
        shutil.rmtree(staging)
    os.makedirs(staging)
    try:
        archive = os.path.join(
            staging, "jdk21.zip" if osname == "windows"
            else "jdk21.tar.gz")
        log("downloading Temurin JDK %d (official Adoptium)" % major)
        downloader(url, archive, log)
        tree = os.path.join(staging, "tree")
        _safe_extract(archive, tree)
        found = None
        for dirpath, _dirs, files in os.walk(tree):
            if "java.exe" in files or "java" in files:
                if os.path.basename(dirpath) == "bin":
                    found = os.path.dirname(dirpath)
                    break
        if not found:
            return False, "Adoptium archive contains no bin/java"
        dest = os.path.join(tools_dir, "jdk-%d" % major)
        if os.path.isdir(dest):
            shutil.rmtree(dest, ignore_errors=True)
        os.rename(found, dest)
        return True, dest
    except Exception as exc:
        return False, "JDK download failed: %s" % exc
    finally:
        if os.path.isdir(staging):
            shutil.rmtree(staging, ignore_errors=True)


def ensure_jdk(min_major=25, runner=default_runner,
               which=shutil.which, env=None, home=None,
               log=lambda m: None, downloader=None,
               registry_reader=None, sep=None):
    """Make a JDK >= min_major the java tools will see. Danny's
    machine had only jadx's JRE 11, so analyzeHeadless exited 1
    with no explanation. Routes: already-good JDK on disk, then
    winget Temurin, then the official Adoptium archive. Returns
    (ok, detail); refresh pins JAVA_HOME + PATH bin first."""
    env = os.environ if env is None else env

    def refresh():
        return refresh_process_path(
            env=env, registry_reader=registry_reader, sep=sep,
            home=home)

    refresh()
    status = java_status(runner, which, env=env, home=home,
                         min_major=min_major)
    if status["major"] is not None \
            and status["major"] >= min_major:
        return True, "JDK %d at %s" % (status["major"],
                                       status["path"])
    found = ("Java %d" % status["major"]) if status["major"] \
        else "no java"
    log("jdk", "%s found; Ghidra needs JDK %d+ - installing "
               "Temurin JDK %d" % (found, min_major, min_major))
    attempts = []
    if which("winget"):
        winget_id = "EclipseAdoptium.Temurin.%d.JDK" % min_major
        argv = ["winget", "install", "--id", winget_id, "-e",
                "--accept-source-agreements",
                "--accept-package-agreements"]
        log("jdk", "$ " + " ".join(argv))
        rc, tail = _call_runner(
            runner, argv, lambda line: log("jdk", line))
        refresh()
        status = java_status(runner, which, env=env, home=home,
                         min_major=min_major)
        if status["major"] is not None \
                and status["major"] >= min_major:
            log("jdk", "JDK %d ready at %s"
                % (status["major"], status["path"]))
            return True, "JDK %d at %s" % (status["major"],
                                           status["path"])
        attempts.append("winget %s exited %s: %s"
                        % (winget_id, rc, tail or "no output"))
    ok, info = install_jdk_prebuilt(home=home,
                                    log=lambda m: log("jdk", m),
                                    downloader=downloader,
                                    major=min_major)
    if ok:
        env["JAVA_HOME"] = info
        refresh()
        status = java_status(runner, which, env=env, home=home,
                         min_major=min_major)
        if status["major"] is not None \
                and status["major"] >= min_major:
            log("jdk", "JDK %d ready at %s"
                % (status["major"], status["path"]))
            return True, "JDK %d at %s" % (status["major"],
                                           status["path"])
        attempts.append("Adoptium JDK at %s but java -version "
                        "reads %s" % (info, status["major"]))
    else:
        attempts.append(info)
    detail = ("needs JDK %d+ (found %s); JDK install failed: %s"
              % (min_major, found, " | ".join(attempts)))
    log("jdk", detail)
    return False, detail


def install_pip_replacement(name, runner=default_runner,
                            log=lambda m: None, home=None,
                            which=shutil.which):
    """Replace a broken PyPI package with its maintained successor.

    binwalk: PyPI 2.1.0 lacks binwalk.core, so every probe dies
    with ModuleNotFoundError and plain pip loops on "Requirement
    already satisfied". Route: uninstall both distribution names
    (they share the import name), force-reinstall binwalk3 with no
    cache, then put a real CLI where Wand probes: the bundled
    Windows x64 exe copied to ~/.inspecto-wand/tools/binwalk/
    binwalk.exe, or a small API wrapper script elsewhere.
    Returns (ok, detail); callers still probe before claiming."""
    profile = TOOL_PROFILES[name]
    spec = profile.get("pipReplace") or {}
    package = spec.get("package") or name
    home = home or os.path.expanduser("~")
    python = which("python") or which("python3") or "python"
    python = os.path.basename(str(python)) \
        if os.path.dirname(str(python)) and \
        os.path.basename(str(python)) in ("python", "python3",
                                          "python.exe") \
        else python
    steps = []
    remove = spec.get("remove") or [name]
    steps.append([python, "-m", "pip", "uninstall", "-y"] + remove)
    steps.append([python, "-m", "pip", "install", "--user",
                  "--upgrade", "--force-reinstall", "--no-cache-dir",
                  package])
    for argv in steps:
        log("$ " + " ".join(argv))
        rc, tail = _call_runner(runner, argv, log)
        # Uninstall of a missing name exits nonzero on some pip
        # versions; that is fine, the force-reinstall decides.
        if rc not in (0, None) and "uninstall" not in argv:
            return False, ("pip %s failed (exit %s): %s"
                           % (package, rc, tail or "no output"))
    locate = [python, "-c",
              "import binwalk,os;"
              "print(os.path.dirname(binwalk.__file__))"]
    rc, tail = _call_runner(runner, locate, lambda line: None)
    pkg_dir = None
    for line in reversed(str(tail or "").splitlines()):
        cand = line.strip()
        if cand and os.path.isdir(cand):
            pkg_dir = cand
            break
    if pkg_dir is None:
        return False, ("pip %s installed but the binwalk package "
                       "dir was not found (probe: %s)"
                       % (package, tail or "no output"))
    dest_dir = os.path.join(wand_tools_dir(home=home), name)
    os.makedirs(dest_dir, exist_ok=True)
    bundled = os.path.join(pkg_dir, *str(
        spec.get("bundledExe") or "").split("/")) \
        if spec.get("bundledExe") else None
    if bundled and os.path.isfile(bundled):
        dest = os.path.join(dest_dir, profile["binary"] + ".exe")
        shutil.copyfile(bundled, dest)
        log("bundled binwalk v3 exe copied to %s" % dest)
        return True, dest
    # No bundled exe for this platform: wrapper over the v3 API.
    dest = os.path.join(dest_dir, profile["binary"])
    with open(dest, "w", newline="\n") as fh:
        fh.write("#!/usr/bin/env python3\n"
                 "import sys\n"
                 "import binwalk\n"
                 "args = [a for a in sys.argv[1:] "
                 "if not a.startswith('-')]\n"
                 "if '--version' in sys.argv or not args:\n"
                 "    print('binwalk ' + binwalk.__version__)\n"
                 "    raise SystemExit(0)\n"
                 "for module in binwalk.scan(*args, "
                 "extract='-e' in sys.argv):\n"
                 "    for r in module:\n"
                 "        print(hex(r.offset), r.description)\n")
    try:
        os.chmod(dest, 0o755)
    except OSError:
        pass
    log("binwalk API wrapper written to %s" % dest)
    return True, dest


def ensure_tools(names, consent, runner=default_runner, which=shutil.which,
                 progress=None, probe_runner=None, registry_reader=None,
                 env=None, sep=None, home=None, force=()):
    """Install missing tools. Returns one result dict per tool, in
    input order.

    Statuses: already-installed (found + version probe passed, skipped),
    installed (installed + probe passed), failed (with every route's
    reason in detail), no-installer (no route usable and Go bootstrap
    impossible), consent-required (nothing ran), unknown-tool.
    Routes are tried in order - official prebuilt archive first
    where one exists, then winget/choco/pip/go - until one verifies
    by actually running the version probe on the resolved path
    (WinGet Links/Packages, Python Scripts and the Wand tools dir
    included). There is deliberately no "needs-restart": PATH is
    refreshed from the registry in-process, so success is proven
    in-session or the failure says exactly what is still missing.
    """
    env = os.environ if env is None else env
    names = list(names or [])
    force = set(force or ())  # reinstall even when verified (updates)

    def log(tool, message):
        if progress:
            progress(tool, message)

    def refresh():
        return refresh_process_path(env=env,
                                    registry_reader=registry_reader,
                                    sep=sep, home=home)

    def probe(name):
        return probe_tool(name, which=which,
                          probe_runner=probe_runner,
                          env=env, home=home)

    known = [n for n in names if n in TOOL_PROFILES]
    if not consent or not known:
        return [{"tool": n,
                 "status": "unknown-tool" if n not in TOOL_PROFILES
                 else "consent-required"} for n in names]
    # Emergency stop scope: a batch that predates a stop reports
    # every remaining tool stopped and spawns/downloads nothing.
    registry = shared_process_registry()
    generation = registry.baseline()
    if generation is None:
        generation = registry.current_generation()

    def stopped_results():
        return [{"tool": n, "status": "stopped",
                 "detail": "emergency stop: cancelled by owner"}
                for n in names]

    if generation != registry.current_generation():
        return stopped_results()

    refresh()
    log("PATH", "refreshed from registry + go bin dirs (%s) + "
                "WinGet Links + Python Scripts"
        % ", ".join(go_bin_dirs(env, home=home)))
    before = {n: probe(n) for n in known}

    # Bootstrap Go once, up front, when a selected tool may need
    # its go recipe (no usable winget/choco recipe of its own).
    # winget first, choco fallback; refresh PATH after each attempt
    # and re-check with fresh eyes.
    def needs_go_route(name):
        recipes = TOOL_PROFILES[name]["install"]
        if "go" not in recipes:
            return False
        return not any(cand in recipes
                       and installer_available(cand, which)
                       for cand in ("winget", "choco"))

    needs_go = [n for n in known
                if (not before[n]["verified"] or n in force)
                and needs_go_route(n)]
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

    # JDK bootstrap, same shape as Go: a selected tool needing
    # JDK 25+ (ghidra 12.2) on a Java-11-only machine gets Temurin
    # installed before its probe is judged.
    jdk_error = None
    needs_jdk = [n for n in known
                 if (not before[n]["verified"] or n in force)
                 and TOOL_PROFILES[n].get("needsJavaMajor")]
    if needs_jdk:
        ok, detail = ensure_jdk(
            max(TOOL_PROFILES[n]["needsJavaMajor"]
                for n in needs_jdk),
            runner=runner, which=which, env=env, home=home,
            log=log, registry_reader=registry_reader, sep=sep)
        if not ok:
            jdk_error = detail
        refresh()
        # The binary may already be on disk (512 MB Ghidra zip from
        # a previous run) and only the JDK was wrong: re-probe
        # before judging, never redownload to learn that.
        for n in needs_jdk:
            if n not in force:
                before[n] = probe(n)

    results = []
    for name in names:
        if generation != registry.current_generation():
            results.append({"tool": name, "status": "stopped",
                            "detail": "emergency stop: "
                                      "cancelled by owner"})
            continue
        if name not in TOOL_PROFILES:
            results.append({"tool": name, "status": "unknown-tool"})
            continue
        state = before[name]
        if state["verified"] and name not in force:
            results.append({"tool": name,
                            "status": "already-installed",
                            "path": state["path"],
                            "version": state["version"]})
            log(name, "already installed and verified (%s)"
                % (state["version"] or state["path"]))
            continue
        if state["found"]:
            log(name, "binary found at %s but version probe exited "
                      "%s; reinstalling" % (state["path"],
                                            state["probeExitCode"]))
        if state["verified"] and name in force:
            log(name, "updating verified install (%s) - "
                      "reinstalling latest"
                % (state["version"] or state["path"]))
        routes = installer_routes(name, which)
        if not routes:
            if "go" in TOOL_PROFILES[name]["install"] \
                    and bootstrap_error:
                results.append({"tool": name, "status": "failed",
                                "detail": bootstrap_error})
            elif not TOOL_PROFILES[name]["install"] \
                    and not has_prebuilt(name):
                # Detect/note-only: honest no-installer + the note
                # that says how to get/use it, never a guessed id.
                results.append({
                    "tool": name, "status": "no-installer",
                    "detail": "detect-only, no reliable installer "
                              "recipe. %s"
                              % (TOOL_PROFILES[name].get("note")
                                 or "Install it manually, then "
                                    "Re-check.")})
            else:
                results.append({
                    "tool": name, "status": "no-installer",
                    "detail": "needs one of: %s on PATH (install "
                              "Go from go.dev or enable "
                              "winget/choco/python, then retry)"
                              % ", ".join(profile_installers(
                                  TOOL_PROFILES[name]))})
            log(name, "%s: %s" % (results[-1]["status"],
                                  results[-1]["detail"]))
            continue
        attempts = []
        installed = None
        for route in routes:
            if generation != registry.current_generation():
                attempts.append("emergency stop: cancelled by owner")
                break
            if route == "prebuilt":
                log(name, "installing official prebuilt release "
                          "archive")
                ok, info = install_prebuilt(
                    name, log=lambda m, n=name: log(n, m), home=home)
                refresh()
                after = probe(name)
                if ok and after["verified"]:
                    installed = {"tool": name, "status": "installed",
                                 "installer": "prebuilt",
                                 "path": after["path"],
                                 "version": after["version"]}
                    log(name, "installed via prebuilt and verified "
                              "(%s)" % (after["version"]
                                        or after["path"]))
                    break
                if after["found"]:
                    attempts.append(
                        "prebuilt: %s; binary found at %s but its "
                        "version probe exited %s%s"
                        % (info, after["path"],
                           after["probeExitCode"],
                           (": " + after["probeOutput"].strip())
                           if after.get("probeOutput", "").strip()
                           else ""))
                else:
                    attempts.append("prebuilt: " + str(info))
                log(name, "prebuilt route failed (%s)%s"
                    % (info, ", trying next route"
                       if route != routes[-1] else ""))
                continue
            argv = TOOL_PROFILES[name]["install"][route]
            log(name, "installing via %s" % route)
            if route == "pip" and TOOL_PROFILES[name].get(
                    "pipReplace"):
                ok, info = install_pip_replacement(
                    name, runner=runner,
                    log=lambda m, n=name: log(n, m),
                    home=home, which=which)
                rc, tail = (0, info) if ok else (1, info)
            else:
                log(name, "$ " + " ".join(argv))
                rc, tail = _call_runner(
                    runner, argv, lambda line, n=name: log(n, line))
            refresh()
            after = probe(name)
            if after["verified"]:
                installed = {"tool": name, "status": "installed",
                             "installer": route,
                             "path": after["path"],
                             "version": after["version"]}
                if rc not in (0, None):
                    attempts.append(
                        "%s installer exited %s but the binary "
                        "verified" % (route, rc))
                log(name, "installed and verified (%s)"
                    % (after["version"] or after["path"]))
                break
            if after["found"]:
                attempts.append(
                    "%s: binary found at %s but its version probe "
                    "exited %s%s"
                    % (route, after["path"],
                       after["probeExitCode"],
                       (": " + after["probeOutput"].strip())
                       if after.get("probeOutput", "").strip()
                       else ""))
            elif rc == 0:
                checked = go_bin_dirs(env, home=home) \
                    + winget_link_dirs(env, home=home) \
                    + winget_package_dirs(env, home=home) \
                    + python_scripts_dirs(env, home=home)
                attempts.append(
                    "%s: installer exited 0 but %s is still not on "
                    "PATH after a registry refresh (checked: %s)%s"
                    % (route, TOOL_PROFILES[name]["binary"],
                       ", ".join(checked),
                       (": " + tail) if tail else ""))
            else:
                attempts.append(
                    "%s: %s" % (route, tail
                                or "installer exited %s" % rc))
            log(name, "%s route failed: %s" % (route, attempts[-1]))
        if installed is not None:
            if attempts:
                installed["detail"] = " | ".join(attempts)
            results.append(installed)
            continue
        if "go" in TOOL_PROFILES[name]["install"] \
                and bootstrap_error and "go" not in routes:
            attempts.append(bootstrap_error)
        if TOOL_PROFILES[name].get("needsJavaMajor") and jdk_error:
            attempts.append(jdk_error)
        detail = " | ".join(attempts)
        if "virus" in detail.lower() \
                or "potentially unwanted" in detail.lower():
            detail += (" | Windows Defender blocked a download; "
                       "the official prebuilt route avoids Go "
                       "modules. If Defender still blocks, allow "
                       "the file in Windows Security > Protection "
                       "history - do not disable Defender.")
        results.append({"tool": name, "status": "failed",
                        "installer": routes[-1], "detail": detail})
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
# Daily tool update check + optional auto-update
# --------------------------------------------------------------------------
# Danny 2026-12-14: tools get new versions - Wand should scan daily,
# remember the owner's auto-update choice in config, update when told
# to, and say honestly what happened. The companion runs this through
# its cron (kind "tool-update", every 24h by default); the GUI toggle
# saves toolUpdateCheck / toolAutoUpdate into the companion config.
UPDATE_INTERVAL_SEC = 86400
UPDATE_STATE_NAME = "wand-update-state.json"

# Upstream GitHub repo per GUI tool, for latest-release comparison.
TOOL_REPOS = {
    "nuclei": "projectdiscovery/nuclei",
    "httpx": "projectdiscovery/httpx",
    "subfinder": "projectdiscovery/subfinder",
    "katana": "projectdiscovery/katana",
    "ffuf": "ffuf/ffuf",
    "dalfox": "hahwul/dalfox",
    "naabu": "projectdiscovery/naabu",
    "interactsh-client": "projectdiscovery/interactsh",
    "dnsx": "projectdiscovery/dnsx",
    "gau": "lc/gau",
    "waybackurls": "tomnomnom/waybackurls",
    "hakrawler": "hakluke/hakrawler",
    "tlsx": "projectdiscovery/tlsx",
    "cdncheck": "projectdiscovery/cdncheck",
    "asnmap": "projectdiscovery/asnmap",
    "ghidra": "NationalSecurityAgency/ghidra",
    "rizin": "rizinorg/rizin",
    "radare2": "radareorg/radare2",
    "jadx": "skylot/jadx",
    "apktool": "iBotPeaches/Apktool",
    "frida-tools": "frida/frida",
    "objection": "sensepost/objection",
    "binwalk": "ReFirmLabs/binwalk",
    "floss": "mandiant/flare-floss",
    "capa": "mandiant/capa",
    "yara": "VirusTotal/yara",
    "wabt": "WebAssembly/wabt",
    "upx": "upx/upx",
    "detect-it-easy": "horsicq/Detect-It-Easy",
    "r2ghidra": "radareorg/r2ghidra",
    "mobsf": "MobSF/Mobile-Security-Framework-MobSF",
    "binary-ninja": "Vector35/binaryninja-api",
    "ghidramcp": "LaurieWired/GhidraMCP",
    "cutter": "rizinorg/cutter",
    "imhex": "WerWolv/ImHex",
}


def parse_version(text):
    """First semver-ish version in text as a tuple, or None.

    Handles the real probe lines: "[INF] Nuclei Engine Version:
    v3.11.1", "ffuf version: 2.3.0", "alfox v2.13.1" (dalfox banner
    eats its own first letter), plain tags "v2.17.0"."""
    match = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", str(text or ""))
    if not match:
        return None
    return tuple(int(g) if g is not None else 0 for g in match.groups())


def version_str(parsed):
    return "v%d.%d.%d" % parsed if parsed else None


def is_newer(latest, installed):
    """True only when both parse and latest is strictly greater."""
    if not latest or not installed:
        return False
    return tuple(latest) > tuple(installed)


def latest_release_tag(repo, fetcher=None):
    """Latest GitHub release tag for owner/repo. fetcher(repo) may
    return a tag string or the API dict (tests inject it)."""
    if fetcher is not None:
        data = fetcher(repo)
        if isinstance(data, dict):
            return data.get("tag_name")
        return data
    import urllib.request
    req = urllib.request.Request(
        "https://api.github.com/repos/%s/releases/latest" % repo,
        headers={"User-Agent": "inspecto-wand"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode()).get("tag_name")


def check_tool_updates(names=None, probe_fn=None, fetcher=None):
    """Compare installed tool versions with latest upstream releases.

    One row per tool: status up-to-date / update-available /
    not-installed / broken / unknown-version / check-failed.
    updateAvailable is True/False only when both versions parsed;
    None means "cannot honestly say" (missing, no version flag, or
    the upstream check failed) - never guessed."""
    probe = probe_fn or probe_tool
    rows = []
    for name in (names or GUI_TOOLS):
        if name not in TOOL_PROFILES:
            rows.append({"tool": name, "status": "unknown-tool",
                         "updateAvailable": None})
            continue
        state = probe(name)
        row = {"tool": name, "repo": TOOL_REPOS.get(name),
               "installedVersion": None, "latestVersion": None,
               "updateAvailable": None, "detail": None}
        if not state.get("verified"):
            row["status"] = "broken" if state.get("found") \
                else "not-installed"
            rows.append(row)
            continue
        installed = parse_version(state.get("version"))
        row["installedVersion"] = version_str(installed)
        repo = TOOL_REPOS.get(name)
        if not repo:
            row["status"] = "unknown-version"
            row["detail"] = "no upstream repo mapped"
            rows.append(row)
            continue
        try:
            tag = latest_release_tag(repo, fetcher=fetcher)
        except Exception as exc:
            row["status"] = "check-failed"
            row["detail"] = "latest release check failed: %s" % exc
            rows.append(row)
            continue
        latest = parse_version(tag)
        row["latestVersion"] = version_str(latest)
        if installed is None or latest is None:
            # hakrawler/waybackurls have no version flag: binary runs
            # but its version is unknowable from the probe.
            row["status"] = "unknown-version"
            row["detail"] = ("installed version not readable from "
                             "probe; latest is %s"
                             % (row["latestVersion"] or tag))
        elif is_newer(latest, installed):
            row["status"] = "update-available"
            row["updateAvailable"] = True
        else:
            row["status"] = "up-to-date"
            row["updateAvailable"] = False
        rows.append(row)
    return rows


def update_state_path(config_path):
    """State file next to the companion config (or cwd config)."""
    base = os.path.dirname(os.path.abspath(config_path)) \
        if config_path else os.path.expanduser("~")
    return os.path.join(base, UPDATE_STATE_NAME)


def load_update_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_update_state(path, state):
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        return True
    except OSError:
        return False


def run_tool_update(auto_update, names=None, check_fn=None,
                    ensure_fn=None, progress=None, state_path=None,
                    now=None):
    """One daily scan: check every tool, auto-update the outdated
    ones when the owner enabled it. Returns (and persists) the full
    honest result: rows, outdated, updated, failed with reasons.
    Missing tools are reported, never silently installed."""
    now = time.time() if now is None else now

    def log(tool, message):
        if progress:
            progress(tool, message)

    rows = (check_fn or check_tool_updates)(names)
    outdated = [r["tool"] for r in rows
                if r.get("updateAvailable") is True]
    for row in rows:
        log(row["tool"], "%s (installed %s, latest %s)%s" % (
            row["status"], row.get("installedVersion") or "?",
            row.get("latestVersion") or "?",
            (" - " + row["detail"]) if row.get("detail") else ""))
    updated, failed = [], []
    if outdated and auto_update:
        log("update", "auto-update on: updating %s"
            % ", ".join(outdated))
        ensure = ensure_fn or ensure_tools
        results = ensure(outdated, consent=True, force=outdated,
                         progress=progress)
        for res in results:
            if res.get("status") == "installed":
                updated.append(res["tool"])
                log(res["tool"], "updated and verified (%s)"
                    % (res.get("version") or "latest"))
            else:
                failed.append({"tool": res["tool"],
                               "status": res.get("status"),
                               "detail": res.get("detail")})
                log(res["tool"], "update FAILED: %s"
                    % (res.get("detail") or res.get("status")))
    elif outdated:
        log("update", "auto-update off: %d update(s) waiting: %s"
            % (len(outdated), ", ".join(outdated)))
    state = {"checkedAt": now, "autoUpdate": bool(auto_update),
             "rows": rows, "outdated": outdated, "updated": updated,
             "failed": failed,
             "summary": update_summary(rows, updated, failed,
                                       bool(auto_update))}
    if state_path:
        save_update_state(state_path, state)
    return state


def update_summary(rows, updated, failed, auto_update):
    outdated = [r["tool"] for r in rows or []
                if r.get("updateAvailable") is True]
    if failed:
        return ("%d update(s) failed: %s" % (
            len(failed), ", ".join(f["tool"] for f in failed)))
    if updated:
        return "auto-updated %s" % ", ".join(updated)
    if outdated:
        return ("%d update(s) available: %s (auto-update %s)" % (
            len(outdated), ", ".join(outdated),
            "on" if auto_update else "off"))
    return "all installed tools up to date"


def format_update_status(state, auto_update, now=None):
    """Monitor one-liner from the persisted state. Honest when the
    daily job has never run yet."""
    mode = "auto-update on" if auto_update else "auto-update off"
    if not state or not state.get("checkedAt"):
        return ("Tool updates: daily check has not run yet (%s; "
                "first run within a day of Wand starting)" % mode)
    now = time.time() if now is None else now
    age = max(0, int(now - state["checkedAt"]))
    if age < 3600:
        age_txt = "%dm ago" % max(1, age // 60)
    elif age < 86400:
        age_txt = "%dh ago" % (age // 3600)
    else:
        age_txt = "%dd ago" % (age // 86400)
    return "Tool updates: checked %s - %s (%s)" % (
        age_txt, state.get("summary") or "no summary", mode)


def default_update_cron_entry(interval_sec=None):
    """The built-in daily scan job the companion registers itself."""
    return {"name": "wand-tool-update", "kind": "tool-update",
            "intervalSec": int(interval_sec or UPDATE_INTERVAL_SEC),
            "enabled": True, "lastRunAt": 0}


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
