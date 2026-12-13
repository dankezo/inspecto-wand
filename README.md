<p align="center">
  <img src="assets/wand-gem.svg" alt="Inspecto Wand - green galaxy gem" width="220">
</p>

<h1 align="center">Inspecto Wand</h1>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-35d46a" alt="MIT license">
  <img src="https://img.shields.io/badge/python-3.10%2B-35d46a" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/version-3.8.5-35d46a" alt="Version 3.8.5">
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
   finds Python, installs the one optional dependency (certifi), and
   opens the setup window. No Python? It tells you where to get it.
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
| OAST | Callback registry and correlation for blind SSRF/XXE class bugs |
| Race + parser probes | Parallel burst timing stats, parser-differential checks |
| Scheduling | Cron jobs that run without an agent awake |
| Politeness | Heartbeat reports owner idle time; heavy jobs defer while you work |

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

Outbound connections only. No inbound ports on your machine, ever.
The shared contract lives in [PROTOCOL.md](PROTOCOL.md), with an
identical twin in the Agent Inspecto repository.

## Safety model

This program can run commands on your machine, so it is default-deny
by design:

- **Allowlist profiles** - exec only matches argv prefixes you approved.
- **Fences** - files and working directories stay inside folders you chose.
- **Scope fence** - every red-team run needs an explicit per-lane
  target allowlist; out-of-scope targets are refused before exec.
- **Audit** - every run writes a local audit line with argv hash, exit
  code, and duration. Secrets and env values are never logged.
- **Token hygiene** - the relay token lives in the `INSPECTO_TOKEN`
  environment variable only, never in config, argv, or this repo.
- **Kill switch** - create `INSPECTO-KILL` next to the config and all
  exec stops instantly.

For authorized testing only: your own machines and labs, bug bounty
programs, and clients who gave you permission.

## Honest limits

- Race bursts are barrier-released parallel requests, not true HTTP/2
  single-packet framing, and results say so (`singlePacket: false`).
- OAST needs your own callback domain/server; Wand registers and
  correlates, it does not provide the infrastructure.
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
