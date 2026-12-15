# Changelog

## Unreleased (after v3.10.0, same version line)

- **asnmap PDCP onboarding** (build 2026-12-15.7): Tools detects a
  missing free PDCP key, Get free key link, masked paste field,
  Save & verify with a real asnmap lookup, key stored in the user
  PDCP_API_KEY environment (pdcp.yaml off Windows), never in argv
  or logs. Companion refreshes a newly saved key without restart
  and runs asnmap with `-auth=false` so it never prompts under
  no-console; missing-key runs return pdcpConfigured/pdcpKeyUrl/
  pdcpOnboarding instead of spawning asnmap.

- **Setup preflight cleanup + balanced action row** (owner
  2026-12-15 screenshot: Emergency stop orphaned bottom-left;
  asked Setup to detect/remove old jobs still running):
  Setup-Inspecto-Wand.bat runs `--cleanup-old` before launching -
  unregisters every Wand scheduled task, terminates every Wand
  GUI + companion process tree (any folder/version, stopping
  their jobs), re-lists to verify none survive, deletes stale
  lock files, and refuses to launch into a mixed old/new state.
  CONNECT re-registers start-with-Windows for this build.
  Emergency stop now sits in the same full-width action row as
  CONNECT / Gen Prompt / Status / Update, same height.

- **GUI build identity / no masquerade** (owner 2026-12-15: header
  showed Version 3.10.0 Connected, yet Update still said "Updated
  to 3.8.5" - the open window was old code wearing the new
  companion's version): GUI version + build stamp
  (2026-12-15.4) are embedded in inspecto_setup.pyw itself, the
  header and window title show version + build + GUI pid, and the
  single-instance lock payload carries stamp + source hash. A
  running GUI polls its own file: a newer build on disk
  self-restarts the GUI when idle (clear prompt while busy or
  when the disk build is not provably newer). Launching a newer
  build replaces an older/unstamped GUI (restart request, then
  verified-pid termination only for a proven Wand GUI command
  line) instead of showing it; a newer running GUI is never
  replaced by an older launch.

- **Update downgrade guard** (owner 2026-12-15: Update reported
  "Updated to 3.8.5" on a 3.10.0 install): the button fetched
  `inspecto_companion.py` from raw main (stale 3.8.5) and overwrote
  on any version difference. Now numeric version compare refuses
  downgrade/equal/unparsable with a clear message, and the one-file
  overwrite is disabled entirely - a strictly newer source only
  points at the full Wand package so GUI/installer/protocol stay
  in sync. Update never writes any file.

- **No lock latch; proxy one-toggle; old-companion replacement**
  (owner 2026-12-15: safeguard lowest / local full capability;
  live: companion-main reported 3.8.5 killSwitched=true after the
  new final installed): Lock companion toggle/config removed
  entirely - a legacy INSPECTO-KILL file is ignored and deleted on
  startup/CONNECT, `locked`/`killSwitched` are always-false compat
  fields, Emergency stop stays one-shot (current work only).
  New `companion_proxy` on/off/status: finds/installs the gateway
  package itself (gatewayDir, ~/.inspecto-wand/gateway, work
  folder, Downloads; official sing-box download when the binary is
  missing; structured needsSetup naming the exact missing exit
  piece), starts SSH tunnel + sing-box hidden, health-checks
  18789/18080/19090 + clash lane exit-vm, off stops only Wand's
  recorded pids. CONNECT/install disables the old scheduled task
  first, terminates ALL old companion processes (any path),
  verifies none survive, re-registers the task at this build, and
  reports Connected only when the heartbeat version matches the
  GUI (otherwise explicit version-mismatch).

- **Emergency stop is one-shot** (Lock latch part superseded by the entry above)
  (owner 2026-12-15: Emergency stop expected as a one-click event,
  not a persistent toggle; live check showed killSwitched still
  true after reconnect): the button now stops running/queued
  companion-owned work (exec, job steps, tool runs/installs,
  browser profiles, OAST listener) via a thread-safe process
  registry + generation-scoped cancellation, shows
  Stopping.../Stopped N/ready, and creates no latch - the next
  command runs normally.

- **One window, background companion, truthful Connected** (owner
  2026-12-15: too many windows, looks hacked; Wand said connected
  while Inspecto saw nothing): every subprocess (tool probes,
  installers, exec, setx, powershell, taskkill) now runs with
  CREATE_NO_WINDOW + hidden STARTUPINFO under pythonw; GUI and
  companion are single-instance (second launch brings the same
  window forward / exits), closing the window hides it to the
  background while the companion keeps running, and CONNECT
  restarts the recorded companion pid + scheduled task so a new
  token takes effect. Connected is only shown after the relay
  reports a fresh companion heartbeat (<=45s) AND wandAwake=true;
  stale registry entries read "Not connected - stale-heartbeat"
  with the fix. Header polls /sessions every 10s, tool probes
  cache 10 minutes, companion writes a local status receipt
  (no token) for mismatch diagnostics.

- **Ghidra JDK 25 + binwalk3 replacement** (owner log
  2026-12-15): Ghidra 12.2 actually requires JDK 25, so the JDK 21
  bootstrap left the JAVA_HOME unsupported warning and the stale
  pre-bootstrap probe triggered a 512 MB redownload. The installer
  now bootstraps Temurin JDK 25, re-probes the existing binary
  before any download, and never uses the warning line as the
  version. PyPI binwalk 2.1.0 is incomplete (`binwalk.core`
  missing); Wand uninstalls binwalk/binwalk3, force-reinstalls
  binwalk3 with no cache, and copies its bundled Windows exe to
  the Wand tools dir as `binwalk.exe`.

- **Ghidra JDK bootstrap + binwalk script probe** (owner log
  2026-12-14 late, 26/28 verified): Ghidra needs JDK 21+ but the
  box only had jadx's JRE 11, so `analyzeHeadless` exited 1
  unexplained - the installer now detects the Java major, installs
  Temurin JDK 21 via winget (official Adoptium archive fallback),
  pins `JAVA_HOME`/PATH, and failure details name the found Java
  plus the probe output. binwalk's pip sdist ships an extensionless
  Python script in Scripts (no `binwalk.exe`), which Windows cannot
  exec directly (probe exit None) - probes and runs now go through
  the Python interpreter.

- **A/B browser profiles** (`companion_profile`): isolated
  `profile-a`/`profile-b` Edge/Chromium launches with separate
  `--user-data-dir` under the work folder, configured-extension load
  flag, list/status/stop, dry-run plans, honest browser-not-found
  errors. Browser/extension paths are config-only.
- **Download handoff verify** (`companion_download`): whole-file
  streaming sha256 + byte count inside the fence, expected-hash
  verification, receipt JSON (returned, optionally written fenced).
- **SMS OTP helper** (`companion_otp_sms`): status/wait polling of
  the owner-configured Telnyx-style endpoint; fresh + received_at +
  codeLength only, code revealed solely for a fresh code with
  `reveal: true`, never logged. Wire callers cannot choose the URL.
- **Version notice**: Monitor checks relay `GET /version-manifest`
  and banners when `wandLatest`/`latest` is newer; cached,
  best-effort, never blocks. Setup reconnect now preserves
  owner-added config blocks (browserProfiles, smsOtp, scope).

- **Daily tool update scan + auto-update**: the companion registers a
  built-in `wand-tool-update` cron job (every 24h, pressure-valve
  deferred while the command queue is deep) comparing installed tool
  versions against latest upstream GitHub releases for all 15 tools.
  Setup toggles "Daily tool update check" / "Auto-update tools when a
  new version is found" (both default on) save into the companion
  config immediately; auto-update reinstalls outdated tools through
  the verified prebuilt/go routes (`ensure_tools` force path) and
  persists `wand-update-state.json` + an audit record. Monitor shows
  last check, waiting updates, or failures by name. Missing tools are
  reported, never silently installed; version-flag-less tools report
  unknown-version. Agent trigger: `companion_tools` action
  `update_check` / `update`.

## v3.10.0 - 2026-12-14 (Inspecto + Wand, one version line)

The leap release. Honest headline list, each measured in the house lab:

- **Leap oracles**: `diff_oracle` (anon/A/B differential graph ranks BOLA
  candidates with evidence), `replay_compile` (receipt to id-swap,
  role-swap, step-drop, reorder variants), `verifier_kill` (ten innocent
  explanations must die before a finding is reported), `invariant_mine`
  (learns invariants from legitimate flows, flags violations),
  `seed_distill` (typed seeds from the real session).
  Lab: 30 planted cases, naive 9/30, differential 26/30, +verifier
  FP 0/15, +invariant 30/30 FP 0. Lab is self-made; real-target rate
  is not yet proven.
- **Receipt grounding + POE**: a finding is `proven` only when its
  verbatim excerpt matches evidence inside the pack; `pack-verify`
  re-checks independently. Fabricated excerpt strips proven.
- **MemoryKernel**: revision + lease target memory, stale revision 409,
  clean-cell ledger, dedup leases survive restart.
- **Latency floor cut**: median local command 1009ms to 6.1ms
  (long-poll results, parallel read dispatch lanes).
- **Recon breadth**: 15 Wand tool profiles in a recursive event-graph
  with scope_distance, budget, rate caps, auto-disable on error.
- **Knowledge depth**: 32 pattern classes, 13 lane skills from real
  hunts, FP-trap eval (recall 1.0, fpRate 0.20 stated plainly).
- **Coordinator / verifier roles**: lease claim-once, per-role budgets,
  verifier must differ from coordinator and re-checks pack receipts
  before proven, `decided_by` audit on every attempt.
- **Vault**: encrypted passphrase backup/export, corruption reported
  honestly, count-drop warning.
- **Identity**: galaxy iris GIF + slight green veins only while Wand is
  connected; plain green eye otherwise. Wand gem carries its galaxy
  always.
- **Dashboard**: 7 tabs (Overview, Vault, Logs, Tokens, Sessions,
  Target Memory, Process), one-viewport Overview, pentest process
  diagram with real relay numbers only.

Version note: Danny chose 3.10, not 4.0. Inspecto and Wand both ship
3.10.0 on one version line.

