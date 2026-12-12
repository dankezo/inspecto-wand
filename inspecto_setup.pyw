#!/usr/bin/env python3
"""Inspecto Wand setup - double-click, paste token, connect.

Stdlib only (tkinter). Writes ~/.inspecto-companion.json, stores the token
in the INSPECTO_TOKEN user environment variable (never in the config file),
registers the logon task on Windows, and starts the companion.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.expanduser("~/.inspecto-companion.json")
DEFAULT_RELAY = "https://beacon.secuscan.dannyphan.me/bridge"
UPDATE_URL = ("https://raw.githubusercontent.com/dankezo/agent-inspecto/"
              "main/companion/inspecto_companion.py")
PROFILES = {
    "dev": [["git"], ["python"], ["py"], ["npm", "test"], ["npm", "run"],
            ["node"]],
    "lab": [["docker"], ["wsl"], ["powershell"], ["VBoxManage"]],
    "setup": [["winget"], ["choco"], ["go"]],
}
BG = "#0a0f0c"
CARD = "#121a14"
GREEN = "#35d46a"
GREEN_DARK = "#1d7a3f"
TEXT = "#e8f2ea"
MUTED = "#8fa596"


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


def install(token, config, autostart):
    os.makedirs(config["fences"][0], exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(config, fh, indent=2)
    if sys.platform.startswith("win"):
        subprocess.run(["setx", "INSPECTO_TOKEN", token],
                       capture_output=True, check=True)
        os.environ["INSPECTO_TOKEN"] = token
        script = os.path.join(HERE, "install-windows.ps1")
        cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-File", script,
               "-Token", token]
        if not autostart:
            cmd.append("-NoAutostart")
        subprocess.run(cmd, capture_output=True, text=True, check=True)
    else:
        os.environ["INSPECTO_TOKEN"] = token
        subprocess.Popen(
            [sys.executable, os.path.join(HERE, "inspecto_companion.py"),
             CONFIG_PATH],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)


def check_update():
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


def main():
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.title("Inspecto Wand")
    # Wand's mark is the green galaxy gem (the eye belongs to Inspecto).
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
    root.resizable(False, False)

    def label(text, row, color=TEXT, size=10, bold=False):
        tk.Label(root, text=text, bg=BG, fg=color,
                 font=("Segoe UI", size, "bold" if bold else "normal")
                 ).grid(row=row, column=0, columnspan=3, sticky="w",
                        padx=22, pady=(10, 2))

    def entry(row, value="", show=None):
        var = tk.StringVar(value=value)
        field = tk.Entry(root, textvariable=var, show=show or "",
                         bg=CARD, fg=TEXT, insertbackground=GREEN,
                         relief="flat", font=("Segoe UI", 11))
        field.grid(row=row, column=0, columnspan=3, sticky="ew",
                   padx=22, ipady=7)
        return var

    eye = tk.Canvas(root, width=64, height=40, bg=BG, highlightthickness=0)
    eye.grid(row=0, column=0, padx=(22, 0), pady=(18, 0), sticky="w")
    galaxy = {"awake": False, "angle": 0.0, "job": None}

    def draw_eye():
        import math
        eye.delete("all")
        eye.create_oval(4, 6, 60, 34, outline=GREEN, width=2)
        eye.create_oval(22, 10, 42, 30, fill=GREEN_DARK, outline="")
        if galaxy["awake"]:
            # Green galaxy inside the iris: spiral arms + star specks.
            for arm in range(3):
                for step in range(14):
                    t = step / 14.0
                    ang = galaxy["angle"] + arm * 2.094 + t * 2.6
                    rad = 1.5 + t * 8.0
                    x = 32 + rad * math.cos(ang)
                    y = 20 + rad * 0.82 * math.sin(ang)
                    r = 1.6 - t * 0.9
                    color = "#a7f3d0" if step % 3 == 0 else "#4ade80"
                    eye.create_oval(x - r, y - r, x + r, y + r,
                                    fill=color, outline="")
            for sx, sy in ((27, 15), (37, 14), (35, 25), (28, 24)):
                eye.create_oval(sx - 1, sy - 1, sx + 1, sy + 1,
                                fill="#ffffff", outline="")
        eye.create_oval(28, 15, 36, 25, fill=BG, outline="")

    def galaxy_tick():
        if not galaxy["awake"]:
            galaxy["job"] = None
            draw_eye()
            return
        galaxy["angle"] += 0.045
        draw_eye()
        galaxy["job"] = root.after(50, galaxy_tick)

    def set_wand_awake(awake):
        galaxy["awake"] = bool(awake)
        if galaxy["awake"] and galaxy["job"] is None:
            galaxy_tick()
        else:
            draw_eye()

    draw_eye()
    tk.Label(root, text="Inspecto Wand", bg=BG, fg=TEXT,
             font=("Segoe UI", 17, "bold")).grid(
                 row=0, column=1, sticky="w", pady=(18, 0))
    tk.Label(root, text="Paste your token, hit Connect, done. Version %s"
             % local_version(), bg=BG, fg=MUTED,
             font=("Segoe UI", 10)).grid(row=1, column=0, columnspan=3,
                                         sticky="w", padx=22)

    label("Wand token (from the Inspecto dashboard)", 2, bold=True)
    token_var = entry(3, show="*")
    show_var = tk.BooleanVar(value=False)

    def toggle_show():
        for widget in root.grid_slaves(row=3):
            widget.configure(show="" if show_var.get() else "*")

    tk.Checkbutton(root, text="Show token", variable=show_var,
                   command=toggle_show, bg=BG, fg=MUTED,
                   selectcolor=CARD, activebackground=BG,
                   activeforeground=TEXT).grid(row=4, column=0, sticky="w",
                                                padx=22)

    label("This machine's name on the dashboard", 5, bold=True)
    instance_var = entry(6, "companion-main")
    label("Work folder (the agent can only touch files in here)", 7, bold=True)
    work_var = entry(8, "C:\\inspecto-work")

    def pick_dir():
        chosen = filedialog.askdirectory()
        if chosen:
            work_var.set(chosen)

    tk.Button(root, text="Choose folder...", command=pick_dir, bg=CARD,
              fg=TEXT, relief="flat", font=("Segoe UI", 10)).grid(
                  row=9, column=0, sticky="w", padx=22, pady=(6, 0))
    label("Relay", 10, bold=True)
    relay_var = entry(11, DEFAULT_RELAY)

    autostart_var = tk.BooleanVar(value=True)
    tk.Checkbutton(root, text="Start with Windows",
                   variable=autostart_var, bg=BG, fg=TEXT,
                   selectcolor=CARD, activebackground=BG,
                   activeforeground=TEXT).grid(row=12, column=0,
                                                sticky="w", padx=22,
                                                pady=(12, 0))
    profile_vars = {}
    frame = tk.Frame(root, bg=BG)
    frame.grid(row=13, column=0, columnspan=3, sticky="w", padx=22)
    tk.Label(frame, text="Command access:", bg=BG, fg=MUTED,
             font=("Segoe UI", 10)).pack(side="left")
    for name, text in (("dev", "Dev (git/python/node)"),
                       ("lab", "Lab (docker/wsl)"),
                       ("setup", "Setup (winget/choco)")):
        var = tk.BooleanVar(value=True)
        profile_vars[name] = var
        tk.Checkbutton(frame, text=text, variable=var, bg=BG, fg=TEXT,
                       selectcolor=CARD, activebackground=BG,
                       activeforeground=TEXT).pack(side="left")

    status = tk.Label(root, text="Not connected yet.", bg=BG, fg=MUTED,
                      font=("Segoe UI", 10), wraplength=460, justify="left")
    status.grid(row=15, column=0, columnspan=3, sticky="w", padx=22,
                pady=(10, 16))

    def say(text, ok=None):
        status.configure(text=text,
                         fg=GREEN if ok else ("#e06c5a" if ok is False
                                              else MUTED))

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
        try:
            install(token, config, autostart_var.get())
        except Exception as exc:  # surfaced to the owner, never swallowed
            say("Install failed: %s" % exc, ok=False)
            return
        set_wand_awake(True)
        say("Wand is awake. Check the dashboard for: %s" % config["instance"],
            ok=True)

    def check_status():
        token = token_var.get().strip() or os.environ.get(
            "INSPECTO_TOKEN", "")
        if not token:
            say("A token is needed to check status.", ok=False)
            return
        try:
            data = relay_sessions(relay_var.get(), token,
                                  instance_var.get())
        except Exception as exc:
            say("Could not reach the relay: %s" % exc, ok=False)
            return
        sessions = data.get("sessions") or data.get("instances") or []
        names = [s.get("instance") or s.get("name") for s in sessions
                 if isinstance(s, dict)]
        if instance_var.get() in names:
            set_wand_awake(True)
            say("Wand is awake - online on the relay: %s" % ", ".join(
                n for n in names if n), ok=True)
        else:
            say("Relay answered but %s is not there yet. Wait 15 seconds and retry."
                % instance_var.get(), ok=False)

    def update():
        say("Checking for updates...")
        root.update_idletasks()
        try:
            say(check_update(), ok=True)
        except Exception as exc:
            say("Update failed: %s" % exc, ok=False)

    def kill_switch():
        marker = os.path.join(os.path.dirname(CONFIG_PATH),
                              "INSPECTO-KILL")
        if os.path.exists(marker):
            os.remove(marker)
            say("Companion re-enabled (kill switch removed).", ok=True)
        else:
            open(marker, "w").close()
            say("Emergency stop is on. Hit again to re-enable.", ok=False)

    buttons = tk.Frame(root, bg=BG)
    buttons.grid(row=14, column=0, columnspan=3, sticky="ew", padx=22,
                 pady=(14, 0))
    tk.Button(buttons, text="CONNECT", command=connect, bg=GREEN,
              fg="#06280f", relief="flat",
              font=("Segoe UI", 12, "bold"), padx=26, pady=9).pack(
                  side="left")
    for text, cmd in (("Status", check_status),
                      ("Update", update),
                      ("Emergency stop", kill_switch)):
        tk.Button(buttons, text=text, command=cmd, bg=CARD, fg=TEXT,
                  relief="flat", font=("Segoe UI", 10), padx=14,
                  pady=9).pack(side="left", padx=(8, 0))

    root.mainloop()


if __name__ == "__main__":
    main()
