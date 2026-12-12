#!/usr/bin/env python3
"""Tier 6 cloud fleet: instance registry + scheduler + spawn configs.

Every Inspecto instance (Danny's Edge, a cloud Chromium, a companion in a
cloud box) heartbeats capabilities to the relay; /sessions is the registry.
This tool picks the right instance for a task and generates spawn configs
for ephemeral cloud instances. It never spawns paid infrastructure itself:
spawning runs through Danny's existing authorized routes (E2B via Super-API,
InstaBox) with explicit cost caps in the generated config.
"""
import json


def pick_instance(instances, needs):
    """needs: {kind: extension|companion, realSession: bool, companion: bool,
    geo: str|None, maxAgeSeconds: int}. Returns (instance, reasons) or
    (None, reasons). Fresh heartbeat and not-hung are hard requirements."""
    needs = needs or {}
    max_age = needs.get("maxAgeSeconds", 90)
    scored = []
    reasons = []
    for inst in instances:
        name = inst.get("instance")
        if inst.get("ageSeconds", 1e9) > max_age:
            reasons.append("%s: stale heartbeat" % name)
            continue
        if inst.get("hung"):
            reasons.append("%s: handler hung" % name)
            continue
        kind = inst.get("kind") or "extension"
        if needs.get("kind") and kind != needs["kind"]:
            reasons.append("%s: kind %s != %s" % (name, kind, needs["kind"]))
            continue
        caps = inst.get("capabilities") or {}
        if needs.get("realSession") and not caps.get("realSession"):
            reasons.append("%s: no real session" % name)
            continue
        if needs.get("companion") and not caps.get("companion"):
            # companion may be a sibling instance on the same host tag
            host = caps.get("host")
            sibling = any((i.get("kind") == "companion"
                           and (i.get("capabilities") or {}).get("host") == host
                           and host)
                          for i in instances)
            if not sibling:
                reasons.append("%s: no companion attached" % name)
                continue
        if needs.get("geo") and caps.get("geo") != needs["geo"]:
            reasons.append("%s: geo %s != %s" % (name, caps.get("geo"),
                                                 needs["geo"]))
            continue
        # Prefer: real session when asked, then cheapest cost class, then
        # freshest heartbeat. Danny's own browser is cost class "owner" and
        # is only chosen when a real session is required, so cloud work does
        # not squat on his machine.
        cost_rank = {"free": 0, "cloud": 1, "owner": 2}.get(
            caps.get("costClass"), 1)
        if caps.get("costClass") == "owner" and not needs.get("realSession"):
            cost_rank = 9
        scored.append((cost_rank, inst.get("ageSeconds", 0), inst))
    if not scored:
        return None, reasons
    scored.sort(key=lambda t: (t[0], t[1]))
    chosen = scored[0][2]
    return chosen, reasons + ["chose %s" % chosen.get("instance")]


def spawn_config(provider, instance_name, relay_url, opts=None):
    """Generate (not execute) an ephemeral cloud instance recipe:
    headless Chromium + Inspecto extension + companion, cost-capped,
    self-terminating. Token is referenced by env name, never embedded."""
    opts = opts or {}
    ttl_minutes = min(int(opts.get("ttlMinutes", 60)), 480)
    max_cost_usd = float(opts.get("maxCostUsd", 1.0))
    setup = [
        "mkdir -p /tmp/inspecto-fleet && cd /tmp/inspecto-fleet",
        "# extension + companion arrive as the packaged house build zip",
        "unzip -o inspecto-house.zip -d ext",
        "cat > companion.json <<'JSON'\n" + json.dumps({
            "relay": relay_url, "instance": instance_name + "-companion",
            "fences": ["/tmp/inspecto-fleet/work"],
            "profiles": {"dev": [["python3"], ["git"], ["node"]]},
        }, indent=1) + "\nJSON",
        "mkdir -p /tmp/inspecto-fleet/work",
    ]
    launch = [
        "INSPECTO_TOKEN=$INSPECTO_TOKEN nohup python3 companion/inspecto_companion.py companion.json > companion.log 2>&1 &",
        "nohup chromium --headless=new --disable-gpu --no-sandbox "
        "--load-extension=/tmp/inspecto-fleet/ext "
        "--user-data-dir=/tmp/inspecto-fleet/profile about:blank "
        "> chromium.log 2>&1 &",
        "# self-terminate at TTL so a forgotten instance cannot bill forever",
        "(sleep %d && pkill -f inspecto-fleet) &" % (ttl_minutes * 60),
    ]
    return {
        "provider": provider,
        "instance": instance_name,
        "relay": relay_url,
        "ttlMinutes": ttl_minutes,
        "maxCostUsd": max_cost_usd,
        "costGuardrail": "refuse spawn if provider estimate exceeds maxCostUsd; "
                         "instance self-terminates at ttlMinutes",
        "tokenEnv": "INSPECTO_TOKEN",
        "setup": setup,
        "launch": launch,
        "capabilities": {"kind": "extension", "realSession": False,
                         "companion": True, "costClass": "cloud",
                         "geo": opts.get("geo")},
        "note": "Ephemeral clean instance: no Danny session, no vault. "
                "Real-session work stays on the owner instance.",
    }


if __name__ == "__main__":
    import sys
    print(json.dumps(spawn_config(
        sys.argv[1] if len(sys.argv) > 1 else "e2b",
        sys.argv[2] if len(sys.argv) > 2 else "fleet-1",
        sys.argv[3] if len(sys.argv) > 3 else
        "https://beacon.secuscan.dannyphan.me/bridge"), indent=1))
