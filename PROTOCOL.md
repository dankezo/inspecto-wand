# Inspecto Protocol - shared contract

This file is the contract between **Agent Inspecto** (browser extension,
relay, client, MCP server) and **Inspecto Wand** (native companion).
An identical twin lives in the other repository. Any change to this
contract must land in both repositories in the same pass, with the
version pairing rule below respected. If the two copies differ, the
contract is broken until they match again.

## Transport

- One relay rendezvous. Instances connect outbound only; no inbound
  ports on the owner's machine, ever.
- Base URL is configured per instance (Wand config key `relay`).
- All bodies are JSON. Command payloads are never written to audit
  logs; audit entries carry hashes only.

## Headers (every request)

| Header | Meaning |
|---|---|
| `X-Bridge-Token` | Per-agent relay token. Never in config files, argv, or logs. Wand reads it from env `INSPECTO_TOKEN`. |
| `X-Inspecto-Instance` | Instance label, e.g. `main`, `companion-main`. Routing key. |
| `X-Inspecto-Kind` | `extension` or `companion`. Drives the kind fence. |
| `X-Inspecto-Version` | Sender version, e.g. `3.8.0`. |

## Endpoints

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /cmd` | agent | Typed command `{type, instance, params, timeout}` returns `{id}`. |
| `GET /poll` | instance | Long poll (25s) for the next command addressed to this instance. |
| `POST /ack` | instance | `{id}` receipt ack; response may carry `cancelled`. |
| `POST /result` | instance | `{id, ok, result\|error}` stores the outcome. |
| `GET /result/<id>` | agent | `{status: pending\|acked\|done\|cancelled, hung, ...}`. |
| `POST /cancel` | agent | `{id}` cancels a queued or acked command. |
| `POST /heartbeat` | instance | `{instance, kind, handler, capabilities}` honest liveness state. |
| `GET /sessions` | agent | Instance registry: kind, age, hung flag, capabilities. |
| `POST /progress` | instance | `{id, step, status, line}` streaming job progress. |
| `GET /progress/<id>` | agent | Progress lines for a running job. |
| `GET /events`, `POST /events` | both | Watcher triggers and notifications (SSE/poll). |

## Kind fence (fail closed, both ways)

- Companion command types are delivered only to instances polling with
  `X-Inspecto-Kind: companion`. Extension types are never delivered to
  a companion, and companion types are never delivered to an extension.
- Companion types: `companion_exec`, `companion_job`, `companion_file`,
  `companion_lab`, `companion_sysinfo`, `companion_tools`,
  `companion_cron`, `companion_oast`, `companion_race`,
  `companion_parser`.
- Extension types are enumerated in the relay (`KNOWN_TYPES` in
  `relay/server.py` in the Inspecto repository).

## Heartbeat

- Every ~15 seconds. Extension heartbeat carries handler state (queue
  depth, oldest command age, last completed, uptime, reload counter).
- Wand heartbeat carries kind `companion`, capabilities (host, OS,
  tools detected, lab providers), and owner idle seconds on Windows so
  schedulers can defer heavy jobs while the owner is active.
- A fresh heartbeat with a stuck queue is reported as hung, never
  silently healthy.

## Job protocol (Wand)

`companion_job` params: named profile, fenced cwd, idempotent setup
steps (`checkArgv` then `installArgv` only when the check fails),
ordered steps with per-step timeout, artifact globs, `continueOnError`.
Progress streams via `/progress`. The result bundle carries exit codes,
duration, logs, artifacts with sha256 (base64 inline up to 2 MB each),
and honest partial failure naming the exact failing step.

## OAST

`companion_oast` actions: `register` (mint a unique callback label
under the owner's `oastDomain`, bound to a correlation id), `list`,
`poll` (parse interaction lines, correlate hits back to the probe that
planted the payload). Callback infrastructure belongs to the owner;
probe targets follow the scope mode below.

## Scope config (Tier 9)

- `scope_import` (extension command, pure computation) turns a
  caller-supplied program dump (bounty-targets-data shape, HackerOne
  structured_scopes, Intigriti domains, plain lists or text) into a
  scope config: `{kind: "inspecto-scope-config", version: 1,
  scopeMode: "warn", rules, exclusions, needsManualReview, counts}`.
  Import is fail-closed: only exact hosts, *.wildcards (subdomains
  only, never the apex), URLs with optional path prefix, IPs and
  CIDRs become anchored rules; anything ambiguous is listed under
  needsManualReview and never becomes a rule. Manual rules
  (`origin: "manual"`) survive re-import.
- Both sides accept `params.scopeConfig` wherever they accept
  `params.scope`: Inspecto probes and Wand tool/race/parser checks
  warn by match distance (0 exact/url/ip/cidr, 1 wildcard, 2 near,
  3 unrelated; exclusions always warn) and block only under explicit
  `scopeMode: "strict"`. Warn-and-log remains the default.
- `excavate` (passive netlog event extraction) and `triage`
  (7-question gate, FP traps, coverage ledger) are extension-side
  commands; packs carry excavate/triage/coverage sections inside the
  signature chain, and a triage/coverage FAIL strips the proven
  label.

## Identity rule

The eye belongs to Inspecto; the green galaxy gem belongs to Wand.
Inspecto's iris stays plain by default and upgrades to the green
galaxy only while Wand is connected, proven by a fresh companion
heartbeat in `/sessions`. Wand offline or never paired means plain
iris and no galaxy anywhere on Inspecto surfaces (floating eye,
popup, dashboard). Wand's own gem icon carries its galaxy always,
because the gem is Wand itself. When Wand is absent, Inspecto may
show one compact, dismissible gem row introducing Wand; dismissal is
remembered, and the row disappears the moment Wand connects.

## Safety invariants

- Default deny: Wand exec only via named allowlist profiles, files and
  cwd only inside configured fence directories, red-team tool runs only
  with scope warn-and-log by default; refused before exec only in strict scopeMode.
- Kill switch file next to the Wand config stops all exec.
- Secrets never appear in results, logs, audit entries, or this repo.
  Audit lines carry argv hashes, exit codes, durations.

## Version pairing

- Inspecto and Wand share one version line (Inspecto 3.8.6, Wand 3.8.5). A
  protocol change bumps both, updates both PROTOCOL.md twins, and the
  relay rejects unknown command types rather than guessing.
- Wire compatibility anchors that must not change silently: instance
  default `companion-main`, config filename
  `~/.inspecto-companion.json`, env var `INSPECTO_TOKEN`, Windows task
  name `AgentInspectoCompanion`, relay kind string `companion`.
