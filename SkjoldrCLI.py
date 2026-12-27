#!/usr/bin/env python3
"""
Skjoldr Firewall CLI (Fedora/Linux port) — Avars/Mk2 daemon integration entry point.

Fedora port of SkjoldrCLI.ps1, ported 2026-08-30. Same verb/option contract and
JSON envelope as the Windows original, so Mk2's skjoldrFirewall.ts needs no
code changes — only addons.skjoldrFirewall.command in Mk2 config needs to
point at this file instead of the .ps1 (Mk2 spawns anything that isn't a
.ps1 directly, per its own isPs1() branch).

Usage: SkjoldrCLI.py <verb> [options]

Verbs:
    status                          Show firewall zone status
    export                          Export current state as a baseline snapshot
    apply --profile <name>          Apply a named profile (conservative | fortress | reset)
    apply --file <path>             Apply a ruleset file (.json)
    restore --snapshot <path>       Restore from an exported baseline snapshot
    lockdown                        Hard stop: radio kill (rfkill) + link-down + zero-exception
                                     firewall. Short of pulling power. See "lockdown vs fortress"
                                     below before ever invoking this for real.
    unlock                          Reverse a lockdown: put the firewall, radios and links back
                                     exactly as they were just before `lockdown` ran.

Lockdown vs fortress — these solve different problems:
  fortress is PORT-based and lets ANY process still reach dns/https/ntp. Most real
  C2/exfil rides exactly those ports, so fortress does NOT reliably stop a competent
  live compromise — it's containment/triage, not a hard stop. This was flagged
  directly (2026-08-30): "what is the point to a hardstop fire wall if it dosnt
  stop when needed?" — fair, and fortress alone isn't it.
  lockdown is a HARDWARE + zero-exception hard stop: rfkill block on wifi/bluetooth
  (kills the radio itself — no process, port, or protocol can transmit through a
  blocked radio) plus best-effort `ip link set down` on every interface plus a
  firewall policy with NO service exceptions at all (not even dns/https/ntp).
  It also turns on firewalld's panic mode. The policy alone is not enough:
  firewalld accepts packets of already-open connections before any policy is
  consulted, so on a cable without root (link-down refused) a live session
  would keep working. Panic mode drops every packet ahead of that check. It
  also drops loopback TCP/UDP, so local services using 127.0.0.1 pause too.
  Panic mode ends at reboot (and so do open connections); the policy stays.
  While locked down, `apply` and `restore` are refused (exit code 3, every
  other error is 1): only `unlock` opens.
  Use lockdown when you mean "cut this box off from every network, right now,"
  short of physically pulling power — and unlike pulling power, Feneris keeps
  running and logging throughout (it makes no outbound calls of its own).
  CAVEAT: this also cuts off the very session invoking it (SSH, or any agent like
  Claude Code that needs its own network access) — `unlock` is a purely local
  operation (no network needed to run it), so recovery just requires a local
  terminal on this machine, not another device.

Options:
    --json                          Output JSON envelope { ok, data } or { ok, error_code, message }
    --dry-run                       Validate and preview without making changes
    --timeout <ms>                  Accepted for caller compatibility; not enforced here

Platform mapping (Windows -> Fedora/firewalld) — read this before assuming parity:
  - Windows' 3 fixed profiles (Domain/Private/Public) -> firewalld's active
    zone(s) on this box's interfaces (usually one: FedoraWorkstation on
    wlp4s0). Every profile op below acts on all currently ACTIVE zones.
  - "Block"/DefaultInboundAction -> zone target DROP (silent discard, same
    semantics Windows "Block" implies — not %%REJECT%%, which answers back).
  - conservative: target=DROP, strip the wide 1025-65535 tcp/udp open range
    (this is Fedora's own stock default, not something added later — see
    /usr/lib/firewalld/zones/FedoraWorkstation.xml), drop `ssh` from the
    allowed-services list (sshd is off; re-add explicitly via apply --file
    if it's ever turned back on), enable --set-log-denied=all.
  - fortress: everything conservative does, PLUS an attempt at "block all
    outbound except essentials." Windows does this per-executable via WFP
    (-Program <path>); nftables/firewalld have no equivalent — there is no
    "allow only these 6 binaries outbound" primitive on Linux without an
    external app-firewall daemon (e.g. OpenSnitch). This port approximates
    it with a firewalld POLICY object (ingress-zones=HOST, egress-zones=ANY,
    target=DROP) allowing only dns/https/ntp through. This is a real,
    native firewalld mechanism (not a hack), but it is coarser than the
    Windows version: any process can still reach 443, not just approved
    binaries. Documented here so nobody mistakes this for true parity.
  - apply --file rules with "program" set (Windows per-exe outbound rules)
    are NOT applied — reported back as skipped with an explicit reason,
    never silently dropped or reinterpreted.
  - reset: restores the most recent Skjoldr auto-backup for each active
    zone (taken automatically, once, the first time conservative/fortress
    ever mutates that zone — same "back up before the first destructive
    change" pattern as feneris/break-glass.sh), or falls back to the
    package-shipped stock definition in /usr/lib/firewalld/zones/ if no
    backup exists. Also removes the skjoldr-fortress policy object.

Ruleset file format (for apply --file) — identical schema to the Windows
version, "program" included for schema compatibility but unsupported here:
    {
      "profile": "conservative",       // optional: apply a named profile first
      "rules": [                        // optional: additional custom rules
        {
          "name": "SKJOLDR-Allow-SSH",
          "direction": "inbound",
          "action": "allow",
          "protocol": "TCP",
          "localPort": "22",
          "program": "",               // unsupported on Linux — rule skipped if set
          "remoteMac": "",             // optional, Linux-only: inbound allow from this MAC only
          "enabled": true
        }
      ]
    }

"remoteMac" turns an inbound allow into a rich rule scoped to one source MAC
instead of a zone-wide open port. Use it for LAN-only traffic from a known
device (e.g. mDNS from a printer): a MAC never crosses a router, so the rule
can't be matched from off-LAN over IPv4 or IPv6.

Snapshot files are written to ./skjoldr-snapshots/ relative to this script.
Schema is tagged "v1-linux" (not "v1") so a Windows snapshot can never be
fed into --snapshot here or vice versa — cross-platform restore is refused
by construction, not by a runtime check that could be skipped.

Per the Bastion/Skjoldr separation law: this script only executes what it's
told (a named profile or an explicit ruleset file). It makes no independent
policy decisions — same as the Windows version.
"""

import hashlib
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

try:
    import firewall.client as fwclient
except ImportError:
    fwclient = None

SNAPSHOT_SCHEMA = "v1-linux"
FORTRESS_POLICY_NAME = "skjoldr-fortress"
LOCKDOWN_POLICY_NAME = "skjoldr-lockdown"
LOCKDOWN_POLICY_PRIORITY = -100  # below the default -1, so it is always evaluated before fortress
# Description put on the policy when lockdown could not save the zones and so
# left them alone. It lives in firewalld because the state file may be missing.
ZONES_UNTOUCHED = "skjoldr: zones not locked"
BLOCK_TARGET = "DROP"  # silent discard — matches Windows "Block", not %%REJECT%%
ESSENTIAL_OUTBOUND_SERVICES = ["dns", "https", "ntp"]
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
LOCKDOWN_RADIOS = ["wifi", "bluetooth"]
LINK_WAIT_SECONDS = 5
RFKILL_TYPES = {"wifi": "wlan", "bluetooth": "bluetooth"}  # block name -> name in rfkill --json

EXIT_LOCKED_DOWN = 3  # apply/restore refused by a lockdown; the boot service accepts this code only

SCRIPT_DIR = Path(__file__).resolve().parent
SNAPSHOT_DIR = SCRIPT_DIR / "skjoldr-snapshots"
LOCKDOWN_LOG = SNAPSHOT_DIR / "lockdown-events.log"
LOCKDOWN_STATE = SNAPSHOT_DIR / "lockdown-state.json"

# ── Arg parsing (mirrors SkjoldrCLI.ps1 exactly) ─────────────────────────────

verb = ""
profile = ""
file_arg = ""
snapshot_arg = ""
use_json = False
dry_run = False

_args = sys.argv[1:]
_i = 0
while _i < len(_args):
    a = _args[_i]
    if a == "--json":
        use_json = True
    elif a == "--dry-run":
        dry_run = True
    elif a == "--profile":
        _i += 1
        if _i < len(_args):
            profile = _args[_i]
    elif a == "--file":
        _i += 1
        if _i < len(_args):
            file_arg = _args[_i]
    elif a == "--snapshot":
        _i += 1
        if _i < len(_args):
            snapshot_arg = _args[_i]
    elif a == "--timeout":
        _i += 1
    elif not a.startswith("-") and verb == "":
        verb = a.lower()
    _i += 1


# ── Output helpers (Write-Ok always emits JSON, matching the PS1 original) ──

def write_ok(data: dict) -> None:
    print(json.dumps({"ok": True, "data": data}))


def write_fail(error_code: str, message: str, data: dict | None = None) -> None:
    if use_json:
        payload = {"ok": False, "error_code": error_code, "message": message}
        if data is not None:
            payload["data"] = data
        print(json.dumps(payload))
    else:
        print(f"{error_code}: {message}", file=sys.stderr)


class SkjoldrError(Exception):
    def __init__(self, error_code: str, message: str, data: dict | None = None):
        super().__init__(message)
        self.data = data
        self.error_code = error_code
        self.message = message


# ── Firewalld client ──────────────────────────────────────────────────────────

def _client():
    if fwclient is None:
        raise SkjoldrError("firewalld_unavailable",
                            "python3-firewall (firewall.client) is not installed")
    return fwclient.FirewallClient()


def _config(fc):
    return fc.config()


def get_active_zones(fc) -> list[str]:
    return list(fc.getActiveZones().keys())


def get_zone_data(fc, zone: str) -> dict:
    return zone_dict(zone, fc.getZoneSettings(zone))


def zone_dict(zone: str, s) -> dict:
    return {
        "name": zone,
        "target": s.getTarget(),
        "interfaces": list(s.getInterfaces()),
        "services": list(s.getServices()),
        "ports": [f"{p}/{proto}" for (p, proto) in s.getPorts()],
        "protocols": list(s.getProtocols()),
        "forward": bool(s.getForward()),
        "masquerade": bool(s.getMasquerade()),
        "rich_rules": list(s.getRichRules()),
    }


def get_permanent_zone_data(fc, zone: str) -> dict:
    s = _config(fc).getZoneByName(zone).getSettings()
    return {**zone_dict(zone, s),
            "source_ports": [list(p) for p in s.getSourcePorts()],
            "forward_ports": [list(p) for p in s.getForwardPorts()]}


# ── SHA-256 helper ───────────────────────────────────────────────────────────

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ── Snapshot helpers ─────────────────────────────────────────────────────────

def export_snapshot(fc) -> Path:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    snapshot_path = SNAPSHOT_DIR / f"baseline-{ts}.json"

    zones = get_active_zones(fc)
    payload = {
        "skjoldr_snapshot": SNAPSHOT_SCHEMA,
        "platform": "fedora-firewalld",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "log_denied": fc.getLogDenied(),
        "zones": [get_zone_data(fc, z) for z in zones],
        "fortress_policy_present": FORTRESS_POLICY_NAME in _config(fc).getPolicyNames(),
    }
    snapshot_path.write_text(json.dumps(payload, indent=2))
    return snapshot_path


def set_log_denied(fc, value: str) -> None:
    """firewalld's setLogDenied() throws ALREADY_SET if called with the
    current value — not idempotent. Guard it so repeat applies (fortress
    calls conservative internally; a user may also just run the same
    profile twice) never crash on this."""
    if fc.getLogDenied() != value:
        fc.setLogDenied(value)


def import_snapshot(path: Path) -> dict:
    if not path.exists():
        raise SkjoldrError("file_not_found", f"Snapshot file not found: {path}")
    data = json.loads(path.read_text())
    if data.get("skjoldr_snapshot") != SNAPSHOT_SCHEMA:
        raise SkjoldrError(
            "unrecognised_schema",
            f"Unrecognised or cross-platform snapshot schema: {data.get('skjoldr_snapshot')!r} "
            f"(expected {SNAPSHOT_SCHEMA!r} — a Windows snapshot cannot be restored here)",
        )
    return data


def auto_backup_path(zone: str) -> Path:
    return SNAPSHOT_DIR / f"auto-backup-{zone}.json"


def ensure_auto_backup(fc, zone: str) -> None:
    """Back up a zone's settings the first time Skjoldr ever mutates it —
    same pattern as feneris/break-glass.sh: never overwrite an existing
    backup, so 'reset' always restores the true pre-Skjoldr state."""
    path = auto_backup_path(zone)
    if path.exists():
        return
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "skjoldr_snapshot": SNAPSHOT_SCHEMA,
        "platform": "fedora-firewalld",
        "backed_up_at": datetime.now(timezone.utc).isoformat(),
        "zone": get_zone_data(fc, zone),
        "log_denied": fc.getLogDenied(),
    }, indent=2))


def stock_zone_settings(zone: str) -> dict | None:
    """Read the package-shipped default for a zone directly from
    /usr/lib/firewalld/zones/ — world-readable, no root needed. Used as the
    reset fallback when no Skjoldr auto-backup exists."""
    stock_path = Path(f"/usr/lib/firewalld/zones/{zone}.xml")
    if not stock_path.exists():
        return None
    root = ET.parse(stock_path).getroot()
    return {
        "target": root.get("target", "default"),
        "services": [e.get("name") for e in root.findall("service")],
        "ports": [(e.get("port"), e.get("protocol")) for e in root.findall("port")],
        "protocols": [e.get("value") for e in root.findall("protocol")],
        "forward": root.find("forward") is not None,
        "masquerade": root.find("masquerade") is not None,
        "rich_rules": [],  # stock zone definitions never carry custom rich rules
    }


def apply_zone_settings(fc, zone: str, target: str, services: list[str],
                         ports: list, protocols: list[str],
                         forward: bool, masquerade: bool,
                         rich_rules: list[str] | None = None,
                         source_ports: list | None = None,
                         forward_ports: list | None = None) -> None:
    """rich_rules defaults to None (leave whatever is currently set alone) —
    every caller that actually knows the desired rich-rule state (restore,
    reset) must pass it explicitly. This exists because a "block" apply
    --file rule is rich-rule-based, and forgetting to manage rich rules here
    would make such a block permanent and un-resettable — found via sandbox
    testing, not by inspection."""
    cfg = _config(fc)
    czone = cfg.getZoneByName(zone)
    settings = czone.getSettings()
    settings.setTarget(target)
    settings.setServices(services)
    settings.setPorts([(p, proto) for (p, proto) in ports])
    settings.setProtocols(protocols)
    settings.setForward(forward)
    settings.setMasquerade(masquerade)
    if rich_rules is not None:
        settings.setRichRules(rich_rules)
    if source_ports is not None:
        settings.setSourcePorts([tuple(p) for p in source_ports])
    if forward_ports is not None:
        settings.setForwardPorts([tuple(p) for p in forward_ports])
    czone.update(settings)
    fc.reload()


# ── Firewall operations ──────────────────────────────────────────────────────

def apply_conservative_profile(fc) -> None:
    for zone in get_active_zones(fc):
        ensure_auto_backup(fc, zone)
        data = get_zone_data(fc, zone)
        services = [s for s in data["services"] if s != "ssh"]
        # Strip Fedora's stock wide-open ephemeral-port range; keep anything
        # else (e.g. custom SKJOLDR ports from a prior apply --file) intact.
        ports = [tuple(p.split("/")) for p in data["ports"]
                 if p not in ("1025-65535/tcp", "1025-65535/udp")]
        apply_zone_settings(fc, zone, BLOCK_TARGET, services, ports,
                             data["protocols"], data["forward"], data["masquerade"])
    set_log_denied(fc, "all")


def apply_fortress_profile(fc) -> None:
    apply_conservative_profile(fc)

    cfg = _config(fc)
    settings = fwclient.FirewallClientPolicySettings()
    settings.setIngressZones(["HOST"])
    settings.setEgressZones(["ANY"])
    settings.setTarget(BLOCK_TARGET)
    for svc in ESSENTIAL_OUTBOUND_SERVICES:
        settings.addService(svc)

    if FORTRESS_POLICY_NAME in cfg.getPolicyNames():
        cfg.getPolicyByName(FORTRESS_POLICY_NAME).update(settings)
    else:
        cfg.addPolicy(FORTRESS_POLICY_NAME, settings)
    fc.reload()


def reset_zone(fc, zone: str) -> str:
    """Put one zone back from its auto-backup, else the package default."""
    backup = auto_backup_path(zone)
    if backup.exists():
        data = json.loads(backup.read_text())["zone"]
        apply_zone_settings(
            fc, zone, data["target"], data["services"],
            [tuple(p.split("/")) for p in data["ports"]],
            data["protocols"], data["forward"], data["masquerade"],
            rich_rules=data.get("rich_rules", []),
        )
        return "skjoldr_auto_backup"
    stock = stock_zone_settings(zone)
    if stock is None:
        return "no_backup_no_stock_definition_found"
    apply_zone_settings(
        fc, zone, stock["target"], stock["services"], stock["ports"],
        stock["protocols"], stock["forward"], stock["masquerade"],
        rich_rules=stock["rich_rules"],
    )
    return "package_stock_default"


def apply_reset_profile(fc) -> dict:
    restored = {zone: reset_zone(fc, zone) for zone in get_active_zones(fc)}

    cfg = _config(fc)
    if FORTRESS_POLICY_NAME in cfg.getPolicyNames():
        cfg.getPolicyByName(FORTRESS_POLICY_NAME).remove()

    set_log_denied(fc, "off")
    fc.reload()
    return restored


def invoke_named_profile(fc, name: str):
    if name == "conservative":
        apply_conservative_profile(fc)
        return None
    if name == "fortress":
        apply_fortress_profile(fc)
        return None
    if name == "reset":
        return apply_reset_profile(fc)
    raise SkjoldrError("invalid_profile",
                        f"Unknown profile: '{name}'. Valid: conservative | fortress | reset")


# ── Verb: status ─────────────────────────────────────────────────────────────

def invoke_status(fc) -> None:
    zones = [get_zone_data(fc, z) for z in get_active_zones(fc)]
    write_ok({
        "zones": zones,
        "log_denied": fc.getLogDenied(),
        "fortress_policy_present": FORTRESS_POLICY_NAME in _config(fc).getPolicyNames(),
        "locked_down": is_locked_down(fc),
        "panic_mode": bool(fc.queryPanicMode()),
    })


# ── Verb: export ─────────────────────────────────────────────────────────────

def invoke_export(fc) -> None:
    if dry_run:
        zones = get_active_zones(fc)
        write_ok({
            "dry_run": True,
            "planned_zone_count": len(zones),
            "zones": zones,
            "snapshot_dir": str(SNAPSHOT_DIR),
        })
        return

    snapshot_path = export_snapshot(fc)
    write_ok({
        "snapshot_path": str(snapshot_path),
        "hash": sha256_file(snapshot_path),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    })


# ── Verb: apply ──────────────────────────────────────────────────────────────

def invoke_apply(fc) -> None:
    refuse_if_locked_down(fc)
    if profile != "":
        invoke_apply_profile(fc)
    elif file_arg != "":
        invoke_apply_file(fc)
    else:
        raise SkjoldrError("missing_argument", "apply requires --profile <name> or --file <path>")


def invoke_apply_profile(fc) -> None:
    name = profile.lower().strip()
    valid = ("conservative", "fortress", "reset")
    if name not in valid:
        raise SkjoldrError("invalid_profile", f"Unknown profile: '{profile}'. Valid: {' | '.join(valid)}")

    if dry_run:
        planned = {
            "conservative": "Set active zone(s) target=DROP, strip the 1025-65535 open range, "
                             "drop ssh from allowed services, enable log-denied=all",
            "fortress": "Everything conservative does, plus a HOST-egress policy object "
                        "blocking all outbound except dns/https/ntp (approximation — see script docstring)",
            "reset": "Restore each active zone from its Skjoldr auto-backup (or package "
                     "stock default if none exists); remove the fortress policy object",
        }[name]
        write_ok({"dry_run": True, "profile": name, "planned_action": planned})
        return

    result = invoke_named_profile(fc, name)
    zones = [get_zone_data(fc, z) for z in get_active_zones(fc)]
    payload = {"profile": name, "applied": True, "post_status": {"zones": zones}}
    if result is not None:
        payload["restored_from"] = result
    write_ok(payload)


def invoke_apply_file(fc) -> None:
    path = Path(file_arg)
    if not path.exists():
        raise SkjoldrError("file_not_found", f"Ruleset file not found: {file_arg}")

    ruleset = json.loads(path.read_text())

    if dry_run:
        planned = []
        if ruleset.get("profile"):
            planned.append(f"Apply profile: {ruleset['profile']}")
        rules = ruleset.get("rules", [])
        if rules:
            planned.append(f"Create/evaluate {len(rules)} custom rule(s)")
        write_ok({
            "dry_run": True,
            "file": file_arg,
            "planned_actions": planned,
            "rule_count": len(rules),
        })
        return

    applied = []
    skipped = []

    if ruleset.get("profile"):
        invoke_named_profile(fc, ruleset["profile"].lower().strip())
        applied.append(f"profile:{ruleset['profile']}")

    for zone in get_active_zones(fc):
        ensure_auto_backup(fc, zone)
        cfg = _config(fc)
        czone = cfg.getZoneByName(zone)
        settings = czone.getSettings()
        dirty = False

        for rule in ruleset.get("rules", []):
            name = rule.get("name", "")
            direction = rule.get("direction", "inbound")
            action = rule.get("action", "allow")
            enabled = rule.get("enabled", True)
            protocol = (rule.get("protocol") or "").lower()
            local_port = rule.get("localPort") or ""
            program = rule.get("program") or ""
            remote_mac = (rule.get("remoteMac") or "").lower().strip()

            if not enabled:
                skipped.append({"rule": name, "reason": "disabled"})
                continue
            if program:
                skipped.append({
                    "rule": name,
                    "reason": "per-executable outbound filtering is unsupported on Linux "
                              "(no nftables/firewalld equivalent to Windows -Program); "
                              "use apply --profile fortress for a port-based approximation",
                })
                continue
            if not local_port or not protocol:
                skipped.append({"rule": name, "reason": "protocol and localPort are required on this port"})
                continue

            if remote_mac and not MAC_RE.fullmatch(remote_mac):
                skipped.append({"rule": name, "reason": f"invalid remoteMac: '{remote_mac}'"})
                continue
            if remote_mac and not (direction == "inbound" and action == "allow"):
                skipped.append({"rule": name, "reason": "remoteMac is only supported on inbound allow rules"})
                continue

            if direction == "inbound":
                if action == "allow" and remote_mac:
                    # Source-MAC-scoped allow. No family attribute, so it
                    # covers IPv4 and IPv6 alike; a MAC only exists on the
                    # local link, so nothing routed from off-LAN can match.
                    settings.addRichRule(
                        f'rule source mac="{remote_mac}" port port="{local_port}" '
                        f'protocol="{protocol}" accept'
                    )
                elif action == "allow":
                    settings.addPort(local_port, protocol)
                else:
                    settings.addRichRule(
                        f'rule family="ipv4" port port="{local_port}" protocol="{protocol}" drop'
                    )
                dirty = True
                applied.append(f"rule:{name}")
            else:
                skipped.append({
                    "rule": name,
                    "reason": "outbound port-based rules require apply --profile fortress "
                              "(HOST-egress policy) — not supported via apply --file yet",
                })

        if dirty:
            czone.update(settings)

    fc.reload()
    zones = [get_zone_data(fc, z) for z in get_active_zones(fc)]
    write_ok({"file": file_arg, "applied": applied, "skipped": skipped,
              "post_status": {"zones": zones}})


# ── Verb: restore ────────────────────────────────────────────────────────────

def invoke_restore(fc) -> None:
    if snapshot_arg == "":
        raise SkjoldrError("missing_argument", "restore requires --snapshot <path>")

    refuse_if_locked_down(fc)
    data = import_snapshot(Path(snapshot_arg))

    if dry_run:
        write_ok({
            "dry_run": True,
            "snapshot": snapshot_arg,
            "exported_at": data.get("exported_at"),
            "zone_count": len(data.get("zones", [])),
        })
        return

    for zone_data in data.get("zones", []):
        zone = zone_data["name"]
        ports = [tuple(p.split("/")) for p in zone_data["ports"]]
        apply_zone_settings(fc, zone, zone_data["target"], zone_data["services"],
                             ports, zone_data["protocols"], zone_data["forward"],
                             zone_data["masquerade"],
                             rich_rules=zone_data.get("rich_rules", []))

    if "log_denied" in data:
        set_log_denied(fc, data["log_denied"])

    cfg = _config(fc)
    fortress_present = data.get("fortress_policy_present", False)
    if not fortress_present and FORTRESS_POLICY_NAME in cfg.getPolicyNames():
        cfg.getPolicyByName(FORTRESS_POLICY_NAME).remove()
        fc.reload()

    zones = [get_zone_data(fc, z) for z in get_active_zones(fc)]
    write_ok({
        "snapshot": snapshot_arg,
        "restored": True,
        "exported_at": data.get("exported_at"),
        "post_status": {"zones": zones},
    })


# ── Lockdown helpers (rfkill/ip are separate from firewalld's D-Bus API) ────────

def _run(cmd: list[str], timeout: float = 10) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError as e:
        return 127, "", str(e)
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout running: {' '.join(cmd)}"


def list_links() -> list[dict]:
    """All non-loopback interfaces via `ip -j link show` — works without root."""
    rc, out, _err = _run(["ip", "-j", "link", "show"])
    if rc != 0 or not out:
        return []
    return [link for link in json.loads(out) if link.get("ifname") != "lo"]


def append_lockdown_log(event: dict) -> None:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    with LOCKDOWN_LOG.open("a") as f:
        f.write(json.dumps(event) + "\n")


def link_is_up(link: dict) -> bool:
    return "UP" in (link.get("flags") or [])


def unblocked_radios() -> list[str]:
    """Which LOCKDOWN_RADIOS are on right now. If rfkill can't say, assume
    all of them, so unlock never leaves a radio off without a reason."""
    rc, out, _err = _run(["rfkill", "--json"])
    try:
        if rc != 0:
            raise ValueError(out)
        devices = json.loads(out)["rfkilldevices"]
    except (ValueError, KeyError):
        return list(LOCKDOWN_RADIOS)
    on = {d.get("type") for d in devices if d.get("soft") == "unblocked"}
    return [r for r in LOCKDOWN_RADIOS if RFKILL_TYPES[r] in on]


def set_radios(action: str, radios: list[str], failures: dict) -> dict:
    results = {}
    for radio in radios:
        rc, out, err = _run(["rfkill", action, radio])
        results[radio] = f"{action}ed" if rc == 0 else f"failed: {err or out}"
        if rc != 0:
            failures[f"radio:{radio}"] = err or out or f"exit code {rc}"
    return results


def lockdown_policy_present(fc) -> bool:
    return LOCKDOWN_POLICY_NAME in _config(fc).getPolicyNames()


def is_locked_down(fc) -> bool:
    """The policy is the marker: it goes in before any zone is touched and
    comes out after every zone is back. Panic mode plus a state file is a
    lockdown that failed before the policy."""
    return lockdown_policy_present(fc) or (LOCKDOWN_STATE.exists() and bool(fc.queryPanicMode()))


def lockdown_left_zones_alone(cfg) -> bool:
    policy = cfg.getPolicyByName(LOCKDOWN_POLICY_NAME).getSettings()
    return policy.getDescription() == ZONES_UNTOUCHED


def refuse_if_locked_down(fc) -> None:
    """apply/restore would loosen a lockdown piece by piece. Only unlock may."""
    if is_locked_down(fc):
        raise SkjoldrError("locked_down", "Lockdown is active: run `unlock` first")


def write_lockdown_state(state: dict) -> None:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = LOCKDOWN_STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(LOCKDOWN_STATE)


def zones_before_cut() -> list[str]:
    """Active zones, asked before the radios go off, because NetworkManager
    then takes the interface out of its zone. Capped at 2 seconds so a hung
    firewalld can't hold up the radio kill."""
    rc, out, _err = _run(["firewall-cmd", "--get-active-zones"], timeout=2)
    return [ln.split()[0] for ln in out.splitlines() if ln and not ln[0].isspace()] if rc == 0 else []


def zone_is_locked(zone: dict) -> bool:
    return zone["target"] == BLOCK_TARGET and not (
        zone["services"] or zone["ports"] or zone["protocols"] or zone["rich_rules"])


def read_lockdown_state() -> dict | None:
    if not LOCKDOWN_STATE.exists():
        return None
    try:
        state = json.loads(LOCKDOWN_STATE.read_text())
    except ValueError as e:
        raise SkjoldrError(
            "invalid_lockdown_state",
            f"Still locked down: cannot read {LOCKDOWN_STATE} ({e}). Move that file aside "
            "and run `unlock` again to restore from the Skjoldr auto-backup instead") from e
    return state


# ── Verb: lockdown ───────────────────────────────────────────────────────────

def invoke_lockdown() -> None:
    if dry_run:
        write_ok({
            "dry_run": True,
            "planned_action": (
                "firewalld panic mode (drops every packet, open connections and loopback included); "
                "rfkill block on " + ", ".join(LOCKDOWN_RADIOS) + " (hardware radio kill); "
                "firewall policy with ZERO outbound exceptions (no dns/https/ntp, unlike fortress); "
                "best-effort `ip link set down` on every UP non-loopback interface"
            ),
            "would_affect_interfaces": [link.get("ifname") for link in list_links() if link_is_up(link)],
        })
        return

    failures: dict[str, str] = {}

    def step(name: str, action) -> None:
        # One broken layer must never stop the next one from being cut.
        try:
            action()
        except Exception as e:  # noqa: BLE001 — recorded and reported below
            failures[name] = str(e) or type(e).__name__

    # What unlock has to put back. An earlier state is added to, never replaced:
    # a second lockdown would otherwise record the locked box as the original.
    zones = zones_before_cut()
    links_up = [link["ifname"] for link in list_links() if link_is_up(link)]
    radios_on = unblocked_radios()

    # Radios and links need nothing from firewalld, so they go first.
    rfkill_results = set_radios("block", LOCKDOWN_RADIOS, failures)
    link_results = {}
    for ifname in links_up:
        rc, out, err = _run(["ip", "link", "set", ifname, "down"])
        # Not a failure when refused: without root it always is, and panic
        # mode cuts the traffic on that link.
        link_results[ifname] = "down" if rc == 0 else f"failed (likely needs root): {err or out}"

    state = {"skjoldr_lockdown_state": SNAPSHOT_SCHEMA,
             "at": datetime.now(timezone.utc).isoformat(), "firewall": None}
    fc = None
    zones_saved = False
    recorded = False

    def save_links_and_radios() -> None:
        nonlocal recorded
        old = read_lockdown_state() or {}
        if old.get("released"):
            # That lockdown is over. Only what its unlock could not bring back
            # still counts; the firewall and panic mode are read afresh.
            old = {k: old[k] for k in ("links_up", "radios_on", "guessed") if k in old}
            state.update(old)
        elif old:
            recorded = True  # a released record says nothing about this lockdown
            state.update(old)
            # Panic mode found on a retry is our own, not the user's.
            state.setdefault("panic_mode", False)
        state["links_up"] = sorted({*old.get("links_up", []), *links_up})
        state["radios_on"] = sorted({*old.get("radios_on", []), *radios_on})
        write_lockdown_state(state)

    def connect() -> None:
        nonlocal fc
        client = _client()
        try:
            client.queryPanicMode()  # the client object exists even if firewalld is down
        except Exception as e:
            raise RuntimeError(f"not answering, no firewall layer applied: {e}") from e
        fc = client

    def panic_on() -> None:
        panic = bool(fc.queryPanicMode())
        if "panic_mode" not in state:
            state["panic_mode"] = panic
            if not recorded and lockdown_policy_present(fc):
                # An earlier try locked the box but could not save. Panic mode is
                # its own, and what was on before is unknown: assume everything.
                state.update(panic_mode=False, guessed=True, radios_on=list(LOCKDOWN_RADIOS),
                             links_up=[link["ifname"] for link in list_links()])
            if "save_state" not in failures:
                step("save_panic_state", lambda: write_lockdown_state(state))
        if not panic:
            fc.enablePanicMode()

    def save_firewall() -> None:
        nonlocal zones, zones_saved
        zones = sorted({*zones, *get_active_zones(fc)})
        if lockdown_policy_present(fc) and not lockdown_left_zones_alone(_config(fc)):
            # Already locked: what is there now is not the state to go back to.
            zones_saved = state["firewall"] is not None
            known = {z["name"] for z in (state["firewall"] or {}).get("zones", [])}
            zones = [z for z in zones if z in known]
            return
        state["firewall"] = {
            "zones": [get_permanent_zone_data(fc, z) for z in zones],
            "log_denied": fc.getLogDenied(),
        }
        write_lockdown_state(state)
        zones_saved = True

    def lock_zones() -> None:
        if not zones_saved:
            raise RuntimeError("zones left as they are, because their settings could not be saved")
        for zone in zones:
            ensure_auto_backup(fc, zone)
            apply_zone_settings(fc, zone, BLOCK_TARGET, [], [], [],
                                 get_zone_data(fc, zone)["forward"], False, rich_rules=[],
                                 source_ports=[], forward_ports=[])

    def add_policy() -> None:
        # No addService() calls, deliberately — zero exceptions, unlike
        # fortress's dns/https/ntp. An existing fortress policy is left alone:
        # this policy is evaluated first and drops everything, and unlock then
        # returns the box to fortress, not to something looser.
        cfg = _config(fc)
        settings = fwclient.FirewallClientPolicySettings()
        settings.setIngressZones(["HOST"])
        settings.setEgressZones(["ANY"])
        settings.setTarget(BLOCK_TARGET)
        settings.setPriority(LOCKDOWN_POLICY_PRIORITY)
        exists = LOCKDOWN_POLICY_NAME in cfg.getPolicyNames()
        if not zones_saved and (not exists or lockdown_left_zones_alone(cfg)):
            settings.setDescription(ZONES_UNTOUCHED)
        if exists:
            cfg.getPolicyByName(LOCKDOWN_POLICY_NAME).update(settings)
        else:
            cfg.addPolicy(LOCKDOWN_POLICY_NAME, settings)
        fc.reload()

    step("save_state", save_links_and_radios)
    step("firewalld", connect)
    if fc is not None:
        step("panic_mode", panic_on)
        if "save_state" not in failures:
            step("save_firewall_state", save_firewall)
        # Policy first: is_locked_down and unlock rely on that order.
        step("policy_and_zones", lambda: (
            add_policy(), set_log_denied(fc, "all"), lock_zones()))

    result = {
        "locked_down": not failures,
        "rfkill": rfkill_results,
        "links": link_results,
        "failures": failures,
    }
    step("event_log", lambda: append_lockdown_log({
        "event": "lockdown", "at": datetime.now(timezone.utc).isoformat(), **result}))
    result["locked_down"] = not failures

    if failures:
        raise SkjoldrError(
            "lockdown_incomplete",
            "Lockdown is only partly in place. Failed: "
            + "; ".join(f"{k} ({v})" for k, v in failures.items()), result)
    result["note"] = (
        "Panic mode drops every packet, including connections that were already open. Radios "
        "are off, and the zero-exception policy keeps outbound blocked after a reboot. Run "
        "`unlock` (local-only, no network needed) to reverse.")
    write_ok(result)


# ── Verb: unlock ─────────────────────────────────────────────────────────────

def invoke_unlock(fc) -> None:
    if dry_run:
        write_ok({
            "dry_run": True,
            "planned_action": (
                "put the firewall back as it was just before lockdown (or from Skjoldr's "
                "auto-backup if that was not recorded); remove the lockdown policy object; panic "
                "mode off; bring up the links and unblock the radios that were on before"
            ),
        })
        return

    try:
        panic = bool(fc.queryPanicMode())
        has_policy = lockdown_policy_present(fc)
    except Exception as e:
        raise SkjoldrError(
            "firewalld_unavailable",
            "Nothing was changed: firewalld is not answering. Start it with "
            f"`pkexec systemctl restart firewalld`, then run `unlock` again ({e})") from e

    if not has_policy and not LOCKDOWN_STATE.exists():
        raise SkjoldrError(
            "not_locked_down", "No lockdown is active; nothing was changed"
            + (". Panic mode is on, but not from a recorded lockdown: turn it off with "
               "`firewall-cmd --panic-off`" if panic else ""))

    state = read_lockdown_state()
    firewall = (state or {}).get("firewall")

    # Firewall first, traffic last. If any of this raises, panic mode and the
    # radios stay as they are and the state file is kept, so unlock can be rerun.
    restored = {}
    zones_locked = has_policy and not lockdown_left_zones_alone(_config(fc))
    if zones_locked and firewall:
        for z in firewall["zones"]:
            apply_zone_settings(fc, z["name"], z["target"], z["services"],
                                 [tuple(p.split("/")) for p in z["ports"]],
                                 z["protocols"], z["forward"], z["masquerade"],
                                 rich_rules=z["rich_rules"], source_ports=z["source_ports"],
                                 forward_ports=z["forward_ports"])
            restored[z["name"]] = "pre_lockdown_state"
        set_log_denied(fc, firewall["log_denied"])
    elif zones_locked:
        # Nothing recorded. Reset only zones that are really locked, active or
        # not; fortress and denied-packet logging stay, being the tighter side.
        backed_up = {p.stem.removeprefix("auto-backup-") for p in SNAPSHOT_DIR.glob("auto-backup-*.json")}
        known = set(_config(fc).getZoneNames())
        for zone in sorted({*get_active_zones(fc), *backed_up} & known):
            if zone_is_locked(get_permanent_zone_data(fc, zone)):
                restored[zone] = reset_zone(fc, zone)

    if state is None:
        # Removing the policy removes the last sign of a lockdown, so leave a
        # record for a rerun in case the radios or links fail below.
        state = {"skjoldr_lockdown_state": SNAPSHOT_SCHEMA, "firewall": None, "guessed": True,
                 "links_up": [link["ifname"] for link in list_links()],
                 "radios_on": list(LOCKDOWN_RADIOS)}
        try:
            write_lockdown_state(state)
        except OSError:
            pass  # an unwritable folder must not keep the box locked

    cfg = _config(fc)
    if LOCKDOWN_POLICY_NAME in cfg.getPolicyNames():
        cfg.getPolicyByName(LOCKDOWN_POLICY_NAME).remove()
    fc.reload()
    if fc.queryPanicMode() and not state.get("panic_mode"):
        fc.disablePanicMode()

    failures: dict[str, str] = {}
    # Radios before links: a wifi link can't come up while its radio is blocked.
    rfkill_results = set_radios("unblock", state["radios_on"], failures)

    present = {link["ifname"] for link in list_links()}
    link_results = {}
    errors = {}
    for ifname in state["links_up"]:
        if ifname not in present:
            link_results[ifname] = "no longer present"
            continue
        rc, out, err = _run(["ip", "link", "set", ifname, "up"])
        link_results[ifname] = "up"
        if rc != 0:
            errors[ifname] = err or out or f"exit code {rc}"
    # Refused without root, but NetworkManager raises wifi again by itself
    # shortly after the radio is back.
    deadline = time.monotonic() + LINK_WAIT_SECONDS
    while errors:
        for link in list_links():
            if link_is_up(link):
                errors.pop(link["ifname"], None)
        if not errors or time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    for ifname, err in errors.items():
        link_results[ifname] = f"failed (likely needs root): {err}"
        if not state.get("guessed"):  # without a record, it may well have been down before
            failures[f"link:{ifname}"] = err

    result = {
        "unlocked": not failures,
        "rfkill": rfkill_results,
        "links": link_results,
        "restored_from": restored,
        "failures": failures,
    }
    try:
        append_lockdown_log({"event": "unlock", "at": datetime.now(timezone.utc).isoformat(), **result})
    except OSError as e:
        failures["event_log"] = str(e)
        result["unlocked"] = False
    if failures:
        # The lockdown is over: keep only what a rerun still has to bring back,
        # so a later lockdown can't take this record for the current settings.
        state.update(released=True, firewall=None, links_up=sorted(errors),
                     radios_on=[r for r in state["radios_on"] if f"radio:{r}" in failures])
        try:
            write_lockdown_state(state)
        except OSError as e:
            failures["save_state"] = str(e)
        raise SkjoldrError(
            "unlock_incomplete",
            "Firewall restored, but not everything came back (rerun `unlock`, as root for links). "
            "Failed: " + "; ".join(f"{k} ({v})" for k, v in failures.items()), result)

    if LOCKDOWN_STATE.exists():  # keep it as a receipt
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        LOCKDOWN_STATE.rename(SNAPSHOT_DIR / f"lockdown-state-released-{ts}.json")
    write_ok(result)


# ── Dispatch ─────────────────────────────────────────────────────────────────

def main() -> int:
    try:
        # lockdown connects by itself, after the radios are off: firewalld being
        # down, hung or asking for a password must not delay that.
        fc = None if verb == "lockdown" else _client()
        if verb == "status":
            invoke_status(fc)
        elif verb == "export":
            invoke_export(fc)
        elif verb == "apply":
            invoke_apply(fc)
        elif verb == "restore":
            invoke_restore(fc)
        elif verb == "lockdown":
            invoke_lockdown()
        elif verb == "unlock":
            invoke_unlock(fc)
        else:
            write_fail("unknown_verb",
                       f"Unknown verb: '{verb}'. Expected: status | export | apply | restore | lockdown | unlock")
            return 1
        return 0
    except SkjoldrError as e:
        write_fail(e.error_code, e.message, e.data)
        return EXIT_LOCKED_DOWN if e.error_code == "locked_down" else 1
    except Exception as e:  # noqa: BLE001 — mirrors the PS1's top-level catch-all
        write_fail("internal_error", str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
