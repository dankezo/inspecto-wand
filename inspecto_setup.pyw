#!/usr/bin/env python3
"""Inspecto Wand - setup + live monitor GUI (stdlib tkinter only).

Three tabs:
- Setup: paste token, pick work folder + command profiles, CONNECT.
  Token goes to the INSPECTO_TOKEN user environment variable, never the
  config file. Registers start-with-Windows and starts the companion.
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
DEFAULT_RELAY = ""  # self-host your relay, e.g. https://your-relay.example.com/bridge
UPDATE_URL = ("https://raw.githubusercontent.com/dankezo/inspecto-wand/"
              "main/inspecto_companion.py")
RELEASES_URL = "https://github.com/dankezo/inspecto-wand/releases"
PROFILES = {
    "dev": [["git"], ["python"], ["py"], ["npm", "test"], ["npm", "run"],
            ["node"]],
    "lab": [["docker"], ["wsl"], ["powershell"], ["VBoxManage"]],
    "setup": [["winget"], ["choco"], ["go"]],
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


def build_config(instance, relay, work_dir, profile_names):
    work = work_dir.replace("\\", "/")
    return {
        "relay": relay.rstrip("/"),
        "instance": instance.strip() or "companion-main",
        "fences": [work],
        "auditLog": work + "/companion-audit.jsonl",
        "profiles": {name: PROFILES[name] for name in profile_names
                     if name in PROFILES},
    }


def local_version():
    try:
        from inspecto_companion import VERSION
        return VERSION
    except Exception:
        pass
    try:
        with open(os.path.join(HERE, "inspecto_companion.py"),
                  encoding="utf-8") as fh:
            match = re.search(r'VERSION\s*=\s*"([^"]+)"', fh.read())
        return match.group(1) if match else "?"
    except OSError:
        return "?"


def relay_sessions(relay, token, instance):
    req = urllib.request.Request(
        relay.rstrip("/") + "/sessions",
        headers={"X-Bridge-Token": token,
                 "X-Inspecto-Instance": instance,
                 "X-Inspecto-Kind": "companion"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode() or "{}")


def companion_command(config_path=CONFIG_PATH):
    """How to launch the companion: frozen exe re-invokes itself."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--companion", config_path]
    return [sys.executable, os.path.join(HERE, "inspecto_companion.py"),
            config_path]


def install(token, config, autostart):
    os.makedirs(config["fences"][0], exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)
    if sys.platform.startswith("win"):
        subprocess.run(["setx", "INSPECTO_TOKEN", token],
                       capture_output=True, check=True)
        os.environ["INSPECTO_TOKEN"] = token
        script = os.path.join(EXE_DIR, "install-windows.ps1")
        if os.path.exists(script):
            cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-File",
                   script, "-Token", token]
            if not autostart:
                cmd.append("-NoAutostart")
            subprocess.run(cmd, capture_output=True, text=True, check=True)
        else:  # frozen exe without the script next to it: just start
            subprocess.Popen(companion_command(),
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
    else:
        os.environ["INSPECTO_TOKEN"] = token
        subprocess.Popen(companion_command(),
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         start_new_session=True)


def check_update():
    if getattr(sys, "frozen", False):
        return ("You run the packaged exe (version %s). New builds: %s"
                % (local_version(), RELEASES_URL))
    req = urllib.request.Request(UPDATE_URL,
                                 headers={"User-Agent": "inspecto-setup"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        source = resp.read().decode()
    match = re.search(r'VERSION\s*=\s*"([^"]+)"', source)
    remote = match.group(1) if match else "?"
    if remote == local_version():
        return "Already on the latest version (%s)." % remote
    target = os.path.join(HERE, "inspecto_companion.py")
    if os.path.exists(target):
        os.replace(target, target + ".bak")
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(source)
    return "Updated to %s. Hit Connect to run the new version." % remote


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
    return "missing (via %s)" % "/".join(tool.get("installers") or ["?"])


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------
def main(argv=None):
    import tkinter as tk
    from tkinter import filedialog

    argv = list(sys.argv[1:] if argv is None else argv)
    start_tab = "monitor" if "--monitor" in argv else "setup"
    started_at = time.time()
    events = queue.Queue()

    root = tk.Tk()
    root.title("Inspecto Wand")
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
    root.minsize(520, 640)

    # ---- header: animated galaxy gem -------------------------------------
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=22, pady=(16, 0))
    gem = tk.Canvas(header, width=76, height=64, bg=BG,
                    highlightthickness=0)
    gem.pack(side="left")
    title_box = tk.Frame(header, bg=BG)
    title_box.pack(side="left", padx=(10, 0))
    tk.Label(title_box, text="Inspecto Wand", bg=BG, fg=TEXT,
             font=("Segoe UI", 17, "bold")).pack(anchor="w")
    subtitle = tk.Label(
        title_box, bg=BG, fg=MUTED, font=("Segoe UI", 10),
        text="The hand on this machine. Version %s" % local_version())
    subtitle.pack(anchor="w")
    dot = tk.Canvas(header, width=16, height=16, bg=BG,
                    highlightthickness=0)
    awake_text = tk.Label(header, text="Asleep", bg=BG, fg=MUTED,
                          font=("Segoe UI", 10, "bold"))
    awake_text.pack(side="right", pady=(10, 0))
    dot.pack(side="right", pady=(8, 0), padx=(0, 6))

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

    root.bind("<Unmap>", lambda _e: motion.update(visible=False))
    root.bind("<Map>", lambda _e: (motion.update(visible=True),
                                   gem_tick() if motion["job"] is None
                                   else None))

    # ---- tab bar ----------------------------------------------------------
    tab_bar = tk.Frame(root, bg=BG)
    tab_bar.pack(fill="x", padx=22, pady=(12, 0))
    pages = {}
    tab_buttons = {}

    def show_tab(name):
        for key, page in pages.items():
            page.pack_forget()
            tab_buttons[key].configure(
                bg=CARD_HI if key == name else CARD,
                fg=GREEN if key == name else MUTED)
        pages[name].pack(fill="both", expand=True, padx=22, pady=(10, 16))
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
        lbl.pack(anchor="w", pady=(10, 2))
        return lbl

    def entry(parent, value="", show=None):
        var = tk.StringVar(value=value)
        tk.Entry(parent, textvariable=var, show=show or "", bg=CARD,
                 fg=TEXT, insertbackground=GREEN, relief="flat",
                 font=("Segoe UI", 11)).pack(fill="x", ipady=7)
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
    autostart_var = check(setup, "Start with Windows")
    label(setup, "Command access:", color=MUTED)
    profile_vars = {
        name: check(setup, text) for name, text in (
            ("dev", "Dev (git / python / node)"),
            ("lab", "Lab (docker / wsl)"),
            ("setup", "Setup (winget / choco / go - lets Wand install "
                      "its own tools)"))}
    status_card = tk.Frame(setup, bg=CARD)
    status_card.pack(fill="x", pady=(12, 0))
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
        states = setup_steps(token_var.get(), relay_var.get(),
                             work_var.get())
        for pill, done in zip(step_pills, states):
            pill.configure(bg="#0a2e1a" if done else CARD,
                           fg=GREEN if done else MUTED)
    for _var in (token_var, relay_var, work_var):
        _var.trace_add("write", refresh_steps)
    refresh_steps()

    def connect():
        token = token_var.get().strip()
        if not token:
            say("Paste your token first.", ok=False)
            return
        names = [n for n, v in profile_vars.items() if v.get()]
        config = build_config(instance_var.get(), relay_var.get(),
                              work_var.get(), names)
        say("Installing and connecting...")
        root.update_idletasks()

        def work():
            try:
                install(token, config, autostart_var.get())
            except Exception as exc:
                events.put(("say", "Install failed: %s" % exc, False))
                return
            events.put(("awake", True))
            events.put(("say", "Wand is awake. Check the dashboard for: %s"
                        % config["instance"], True))
        threading.Thread(target=work, daemon=True).start()

    def check_status():
        token = token_var.get().strip() or os.environ.get(
            "INSPECTO_TOKEN", "")
        if not token:
            say("A token is needed to check status.", ok=False)
            return

        def work():
            try:
                data = relay_sessions(relay_var.get(), token,
                                      instance_var.get())
            except Exception as exc:
                events.put(("say", "Could not reach the relay: %s" % exc,
                            False))
                return
            sessions = data.get("sessions") or data.get("instances") or []
            names = [s.get("instance") or s.get("name") for s in sessions
                     if isinstance(s, dict)]
            if instance_var.get() in names:
                events.put(("awake", True))
                events.put(("say", "Wand is awake - online on the relay: "
                            + ", ".join(n for n in names if n), True))
            else:
                events.put(("say", "Relay answered but %s is not there "
                            "yet. Wait 15 seconds and retry."
                            % instance_var.get(), False))
        threading.Thread(target=work, daemon=True).start()

    def update():
        say("Checking for updates...")

        def work():
            try:
                events.put(("say", check_update(), True))
            except Exception as exc:
                events.put(("say", "Update failed: %s" % exc, False))
        threading.Thread(target=work, daemon=True).start()

    def kill_switch():
        marker = os.path.join(os.path.dirname(CONFIG_PATH), "INSPECTO-KILL")
        if os.path.exists(marker):
            os.remove(marker)
            say("Companion re-enabled (kill switch removed).", ok=True)
        else:
            open(marker, "w").close()
            set_awake(False)
            say("Emergency stop is on. Hit again to re-enable.", ok=False)

    buttons = tk.Frame(setup, bg=BG)
    buttons.pack(fill="x", pady=(14, 0))
    hover(tk.Button(buttons, text="CONNECT", command=connect, bg=GREEN,
              fg="#06280f", activebackground="#4ade80", relief="flat",
              font=("Segoe UI", 12, "bold"), padx=26, pady=9),
          GREEN, "#4ade80").pack(side="left")
    for text, cmd in (("Status", check_status), ("Update", update),
                      ("Emergency stop", kill_switch)):
        tk.Button(buttons, text=text, command=cmd, bg=CARD, fg=TEXT,
                  relief="flat", font=("Segoe UI", 10), padx=14,
                  pady=9).pack(side="left", padx=(8, 0))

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
    tk.Button(monitor, text="Refresh now", command=lambda: refresh_monitor(),
              bg=CARD, fg=TEXT, relief="flat",
              font=("Segoe UI", 10), padx=14, pady=7).pack(
                  anchor="w", pady=(8, 0))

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
                    or time.time() - probe_cache["at"] > 60:
                probe_cache["tools"] = [probe_tool(n) for n in GUI_TOOLS]
                probe_cache["at"] = time.time()
            tools = probe_cache["tools"]
            cron = cron_summary(load_cron_entries(CONFIG_PATH),
                                time.time())
            relay = config.get("relay") or relay_var.get()
            instance = config.get("instance") or instance_var.get()
            token = os.environ.get("INSPECTO_TOKEN", "") \
                or token_var.get().strip()
            heartbeat, queue_depth = "no token yet", None
            awake = False
            if token:
                try:
                    data = relay_sessions(relay, token, instance)
                    sessions = data.get("sessions") \
                        or data.get("instances") or []
                    mine = [s for s in sessions if isinstance(s, dict)
                            and (s.get("instance") or s.get("name"))
                            == instance]
                    if mine:
                        awake = True
                        age = mine[0].get("ageSeconds")
                        heartbeat = "online (last seen %ss ago)" % age \
                            if age is not None else "online"
                        handler = mine[0].get("handler") or {}
                        queue_depth = handler.get("queueDepth")
                    else:
                        heartbeat = "relay up, Wand not seen yet"
                except Exception as exc:
                    heartbeat = "relay unreachable: %s" % exc
            uptime = format_uptime(time.time() - started_at)
            events.put(("monitor", {
                "heartbeat": heartbeat, "awake": awake,
                "queue": queue_depth, "uptime": uptime,
                "records": records, "summary": summary, "tools": tools,
                "cron": cron,
                "state": monitor_summary(records, time.time()),
                "auditPath": audit_path}))
        threading.Thread(target=work, daemon=True).start()

    def render_monitor(data):
        set_awake(data["awake"])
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
    label(tools_page, "Wand installs its own red-team tools. Tick what "
          "you want, press Install - already-installed tools are "
          "skipped, failures are reported per tool.", color=MUTED)
    tools_summary = tk.Frame(tools_page, bg=CARD, padx=12, pady=10)
    tools_summary.pack(fill="x", pady=(10, 8))
    tools_summary_text = tk.Label(
        tools_summary, text="Checking tools...", bg=CARD, fg=TEXT,
        font=("Segoe UI", 12, "bold"))
    tools_summary_text.pack(anchor="w")
    tools_progress = tk.Canvas(tools_summary, height=10, bg="#12241a",
                               highlightthickness=0)
    tools_progress.pack(fill="x", pady=(7, 0))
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
    for name in GUI_TOOLS:
        row = tk.Frame(tools_page, bg=CARD, padx=10, pady=3)
        row.pack(fill="x", pady=3)
        var = tk.BooleanVar(value=name in ("nuclei", "httpx", "subfinder",
                                           "katana", "ffuf", "dalfox"))
        tool_vars[name] = var
        tk.Checkbutton(row, text=name, variable=var, bg=CARD, fg=TEXT,
                       selectcolor=CARD_HI, activebackground=CARD,
                       activeforeground=TEXT,
                       font=("Segoe UI", 11, "bold"), width=18,
                       anchor="w").pack(side="left")
        profile = TOOL_PROFILES[name]
        cap = ("cap %s/s" % profile["rateMax"]
               if profile.get("rateMax") else "callback listener")
        tk.Label(row, text="via %s - %s"
                 % ("/".join(sorted(profile["install"])), cap),
                 bg=CARD, fg=MUTED, font=("Segoe UI", 9)).pack(
                     side="left", padx=(4, 0))
        state = tk.Label(row, text="checking...", bg=CARD_HI, fg=MUTED,
                         font=("Segoe UI", 10, "bold"), padx=10, pady=3)
        state.pack(side="right")
        tool_rows[name] = state

    consent_var = check(
        tools_page,
        "I allow Wand to install these tools (setup profile consent)",
        value=False)
    tools_log = tk.Text(tools_page, bg=CARD, fg=TEXT, relief="flat",
                        font=("Consolas", 9), height=5, wrap="word")
    tools_log.pack(fill="both", expand=True, pady=(10, 0))
    tools_log.configure(state="disabled")

    def tools_say(line):
        tools_log.configure(state="normal")
        tools_log.insert("end", line + "\n")
        tools_log.see("end")
        tools_log.configure(state="disabled")

    install_state = {"running": False}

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
        install_button.configure(state="disabled", bg=CARD_HI, fg=MUTED,
                                 text="INSTALLING - LIVE LOG ABOVE")
        tools_say("Installing: %s" % ", ".join(names))

        def work():
            from wand_install import ensure_tools, install_summary
            try:
                results = ensure_tools(
                    names, consent=True,
                    progress=lambda tool, msg: events.put(
                        ("tools-log", "%s: %s" % (tool, msg))))
                for res in results:
                    line = "%s -> %s" % (res["tool"], res["status"])
                    if res.get("version"):
                        line += " (%s)" % res["version"]
                    elif res.get("detail"):
                        line += " (%s)" % res["detail"]
                    events.put(("tools-log", line))
                events.put(("tools-log",
                            "Done: " + install_summary(results) + "."))
            except Exception as exc:
                events.put(("tools-log", "Install crashed: %s" % exc))
            finally:
                events.put(("tools-done", None))
                refresh_tools()
        threading.Thread(target=work, daemon=True).start()

    install_button = hover(
        tk.Button(tools_page, text="INSTALL SELECTED TOOLS",
                  command=install_tools, bg=GREEN, fg="#06280f",
                  activebackground="#4ade80", relief="flat",
                  font=("Segoe UI", 11, "bold"), padx=20, pady=10),
        GREEN, "#4ade80")
    install_button.pack(fill="x", pady=(10, 0))
    tk.Button(tools_page, text="Re-check tools", command=refresh_tools,
              bg=CARD, fg=TEXT, relief="flat", font=("Segoe UI", 10),
              padx=14, pady=7).pack(anchor="w", pady=(8, 0))

    # ---- event pump + periodic monitor refresh -----------------------------
    def pump():
        try:
            while True:
                event = events.get_nowait()
                kind = event[0]
                if kind == "say":
                    say(event[1], ok=event[2])
                elif kind == "awake":
                    set_awake(event[1])
                elif kind == "monitor":
                    render_monitor(event[1])
                elif kind == "tools-done":
                    install_state["running"] = False
                    install_button.configure(
                        state="normal", bg=GREEN, fg="#06280f",
                        text="INSTALL SELECTED TOOLS")
                elif kind == "tools":
                    for tool in event[1]:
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
        except queue.Empty:
            pass
        root.after(150, pump)

    def monitor_loop():
        if pages["monitor"].winfo_ismapped():
            refresh_monitor()
        root.after(5000, monitor_loop)

    saved = load_saved_config()
    if saved:
        instance_var.set(saved.get("instance") or "companion-main")
        relay_var.set(saved.get("relay") or DEFAULT_RELAY)
        if saved.get("fences"):
            work_var.set(saved["fences"][0].replace("/", "\\"))
        say("Saved config found. Paste token and CONNECT, or open "
            "Monitor.", ok=True)
    draw_gem()
    show_tab(start_tab)
    pump()
    root.after(5000, monitor_loop)
    if not motion["reduced"]:
        gem_tick()
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
