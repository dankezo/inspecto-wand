<p align="center">
  <img src="assets/wand-gem.svg" alt="Inspecto Wand - green galaxy gem" width="220">
</p>

<h1 align="center">Inspecto Wand</h1>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-35d46a" alt="MIT license">
  <img src="https://img.shields.io/badge/python-3.10%2B-35d46a" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/version-3.10.0-35d46a" alt="Version 3.10.0">
  <img src="https://img.shields.io/badge/dependencies-none-35d46a" alt="No dependencies">
</p>

**Give your AI agent hands on your own machine - allowlisted, fenced, audited.**

Inspecto Wand is the native companion of
[Agent Inspecto](https://github.com/dankezo/agent-inspecto), the browser
extension that lets AI agents work inside your real, logged-in browser.
Inspecto is the eye. Wand is the hand: a small stdlib-only Python agent
for Windows and Linux that plugs into the same relay and protocol, so
any agent that can reach Inspecto can also run jobs, manage labs, and
drive red-team tools on your machine - inside fences you set.

Identity rule: the eye belongs to Inspecto, the green galaxy gem
belongs to Wand. Inspecto's iris stays plain by default and upgrades
to a green galaxy only while Wand is connected (fresh companion
heartbeat); Wand offline or never paired means plain iris, no galaxy
on any Inspecto surface. Wand's gem carries its galaxy always,
because the gem is Wand itself. Wand awake, eye alight.

## Install in one step

1. Download `agent-inspecto-companion.zip` from the
   [latest release](https://github.com/dankezo/inspecto-wand/releases)
   and unzip it somewhere permanent.
2. Double-click **`Setup-Inspecto-Wand.bat`** (first time only). It
   finds Python, installs the one optional dependency (certifi),
   removes/verifies old Wand tasks and processes, then opens this
   build's setup window. No Python? It tells you where to get it.
3. Paste your relay token, pick a work folder and command profiles,
   hit **CONNECT**. Wand registers itself to start with Windows and
   appears on the Inspecto dashboard as `companion-main`.
4. Open the **Tools** tab and press **INSTALL SELECTED TOOLS** - Wand
   installs its own red-team tools (nuclei, httpx, subfinder, katana,
   ffuf, dalfox, ...) via winget/choco/go. Go itself is bootstrapped
   first when missing (winget, choco fallback), PATH is refreshed
   from the Windows registry plus `~/go/bin` in-process, and a tool
   only counts as installed after its version probe actually runs -
   no close-and-reopen dance, failures reported per tool with the
   reason, installer output streaming live into the log. Nothing
   heavy installs without your tick + click.
5. **Tool updates run themselves**: Wand scans daily (built-in cron,
   no agent needed) comparing each installed tool version against the
   latest upstream GitHub release. In **Setup**, "Daily tool update
   check" and "Auto-update tools when a new version is found" are
   saved to your config the moment you flip them (both on by
   default). With auto-update on, outdated tools reinstall through
   the same verified routes and the result lands in the **Monitor**
   tab + audit log, failures named honestly. With it off, Monitor
   shows which updates are waiting. **Check updates** on the Tools
   tab runs a scan immediately. Tools without a version flag
   (hakrawler, waybackurls) report "unknown-version" - never guessed.

Everyday start: double-click **`Run-Inspecto-Wand.bat`** - it launches
the companion and opens the **Monitor** window (heartbeat, queue,
jobs/findings/last-job/recon-budget cards, activity chart, scheduled
jobs, live audit log, verified tool chips, animated galaxy gem), no
setup questions. `Cai-Dat-Inspecto.bat` remains as an alias for old
shortcuts.

Prefer a single binary? `InspectoWand.exe` (windowed, gem icon) is
built by the GitHub Actions workflow in this repo and attached to
version releases; `build-exe.bat` builds it locally on Windows. The
.bat launchers stay the primary route. Linux:
`INSPECTO_TOKEN=<token> ./install-linux.sh` installs a systemd user
service.

## What it can do

| Capability | Detail |
|---|---|
| Jobs | Idempotent setup recipes, ordered steps, streaming progress, artifact return with sha256, honest partial failure |
| Exec | Named allowlist profiles only, argv prefix matching, per-command timeout |
| Files | Push/pull inside fenced directories, nothing outside |
| Labs | Docker, Hyper-V, VirtualBox, plain process; snapshot reset |
| Red-team tools | nuclei, httpx, subfinder, katana, ffuf, naabu, dalfox, interactsh-client and more, via fixed profiles with rate caps and structured finding parsers |
| OAST | Local callback listener (opt-in, loopback, TTL) + registry/correlation for blind SSRF/XXE, interactsh fallback |
| Race + parser probes | HTTP/2 single-packet attempt with honest fallback to barrier burst, verdict fusion, parser-differential checks |
| Scheduling | Cron jobs that run without an agent awake; heavy cron defers under queue pressure / owner activity |
| Recon graph | Recursive event-graph expansion, scope-distance-priced budget, auto-disable of failing tool profiles |
| Lanes | Short/long command lanes + heartbeat thread: long jobs never block short commands or heartbeat, queueDepth is measured |
| Politeness | Heartbeat reports owner idle time; heavy jobs defer while you work |
| A/B profiles | `companion_profile` launches isolated Edge/Chromium profiles (`profile-a`/`profile-b`, separate `--user-data-dir` under the work folder, optional configured extension), with list/status/stop and dry-run |
| Download verify | `companion_download` stream-hashes a fenced file (whole file) against an expected sha256/bytes and returns a receipt, optionally written as JSON |
| SMS OTP | `companion_otp_sms` polls the owner-configured Telnyx-style endpoint (`smsOtp.url`, config only) for a fresh code; returns `fresh`/`received_at`/`codeLength`, the code only for a fresh code with `reveal: true`, never logged |
| Version notice | Monitor checks the relay `GET /version-manifest` (`{latest, wandLatest, zipUrl, notes}`) and shows an outdated banner; failures stay silent and never block |

The full arsenal and the reasoning behind it:
[REDTEAM-ARSENAL.md](REDTEAM-ARSENAL.md).

## Architecture

```mermaid
flowchart LR
    A[Any AI agent<br/>chat, MCP, script] --> R[Inspecto relay]
    R --> E[Agent Inspecto<br/>the eye - browser extension]
    R --> W[Inspecto Wand<br/>the hand - this repo]
    W --> L[Labs and red-team tools<br/>scope-fenced]
```

Outbound connections only, with one opt-in exception: the OAST
callback listener, loopback by default and TTL-bound, only while
you explicitly run it.
The shared contract lives in [PROTOCOL.md](PROTOCOL.md), with an
identical twin in the Agent Inspecto repository.

## Safety model

This program can run commands on your machine, so it is default-deny
by design:

- **Allowlist profiles** - exec only matches argv prefixes you approved.
- **Fences** - files and working directories stay inside folders you chose.
- **Scope fence** - warn-and-log by default; out-of-scope targets
  warn and run, refusal only in explicit strict mode.
- **Audit** - every run writes a local audit line with argv hash, exit
  code, and duration. Secrets and env values are never logged.
- **Token hygiene** - the relay token lives in the `INSPECTO_TOKEN`
  environment variable only, never in config, argv, or this repo.
- **Emergency stop** - one click stops the jobs running right now
  (exec, job steps, tool runs/installs, browser profiles, queued
  commands) and leaves nothing latched: the next command runs
  normally, there is nothing to turn back off.
- **No lock latch** - there is no Lock toggle and no kill switch
  (owner order: safeguard lowest, local full capability). A legacy
  `INSPECTO-KILL` file is ignored and deleted on startup/CONNECT;
  `locked` / `killSwitched` are always-false compat fields. Token
  auth, audit and rate caps stay.
- **Proxy gateway, one toggle** - `companion_proxy` on/off/status:
  Wand finds the existing gateway package (config `gatewayDir`,
  `~/.inspecto-wand/gateway`, work folder, Downloads), downloads
  official sing-box if only the binary is missing, and starts the
  SSH tunnel + sing-box hidden (ports 18789/18080/19090, lane
  `exit-vm`). Off stops only pids Wand started.
- **Setup replaces old Wand copies** - before launching, Setup
  unregisters Wand scheduled tasks, terminates every Wand GUI and
  companion process tree (any path/version), verifies none survive,
  and refuses a mixed old/new launch. CONNECT re-registers the
  task at this build and only says Connected when the heartbeat
  version matches this GUI.

For authorized testing only: your own machines and labs, bug bounty
programs, and clients who gave you permission.

## Honest limits

- Race: HTTPS targets get a real HTTP/2 single-packet attempt
  (HEADERS withheld, final frames in one write). `singlePacket` is
  true only when that actually happened; otherwise the barrier
  burst runs and the result says so. One write is not a wire-level
  packet guarantee.
- OAST: the local listener is loopback-only by default and only
  exists while you run it - for internet callbacks you still need
  your own domain/server or interactsh, and Wand labels which mode
  is live.
- Windows tool installs depend on winget/choco/go availability and
  antivirus reputation.
- The setup window is tkinter: clear, English, green. Functional
  first, beautiful second.

## Tests

```
bash tests/run_all.sh
```

Behavioral tests for the companion, fleet picker tests, relay
integration against a scratch relay (sibling Inspecto repo or
`INSPECTO_RELAY`), and a mutation spot-check that must kill every
mutant before anything ships.

## License

MIT, by Danny Phan. The eye lives at
[dankezo/agent-inspecto](https://github.com/dankezo/agent-inspecto).


Scope mode: Scope fence is warn-and-log by default (loosest setting): empty scope allows everything, a provided scope list only adds scopeWarnings for out-of-scope targets, and blocking happens only with explicit scopeMode strict. Rate caps and audit logging stay.


## asnmap PDCP key

`asnmap` needs a free ProjectDiscovery Cloud Platform (PDCP) API key.
In Wand, open **Tools**: the asnmap PDCP card shows whether a key is
configured. Press **Get free key**, sign in or sign up at
https://cloud.projectdiscovery.io/settings/api-key, copy the key,
paste it into the masked field, then press **Save & verify**. Wand
stores it in the user `PDCP_API_KEY` environment on Windows (or
`~/.config/projectdiscovery/pdcp.yaml` elsewhere), verifies it with a
real asnmap lookup, clears the field, and never logs or displays the
key. A running companion picks up a newly saved key on the next
asnmap run, no restart needed.
