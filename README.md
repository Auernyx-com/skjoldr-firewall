# Skjoldr Firewall
A lightweight, three-mode Windows Firewall controller with a clean PowerShell GUI — and a daemon-facing CLI for automated governance integration.

> **"The shield they should have given you."**

---

## Two ways to run Skjoldr

| Mode | File | When to use |
|---|---|---|
| **Interactive GUI** | `SkjoldrGUI.ps1` | Direct use at the machine |
| **Daemon / Avars integration** | `SkjoldrCLI.ps1` | Automated governance via Auernyx Mk2 |

Both modes use the same underlying firewall operations. The GUI is for humans at the keyboard. The CLI is for the orchestrator.

---

## Features

### Conservative Mode
- Enables Domain / Private / Public profiles
- Blocks all inbound traffic
- Allows outbound traffic
- Disables unsolicited listening notifications
- Enables logging for allowed and blocked connections

### Fortress Mode
- Enables all profiles
- Blocks both inbound and outbound
- Creates minimal essential outbound exceptions (dns/https/ntp by default)
- **Not a hard stop.** This is a *port-based* allowlist, not per-process: any
  program on the box can still use the dns/https/ntp exceptions, and most
  real-world C2/exfil traffic rides exactly those ports on purpose because
  they're almost always open. Fortress is containment/triage for naive or
  unusual traffic, not a guarantee against a live, competent compromise.
  If you need an actual hard stop, see **Lockdown Mode** below (Linux port only).

### Reset to Defaults
- Restores Windows Firewall to factory settings
- Removes all `SKJOLDR-*` rules

### Status
- Profile state (Domain / Private / Public)
- Default inbound and outbound action per profile
- Logging state

---

## File Overview

### `SkjoldrFirewall.ps1`
Core engine. Implements the firewall operations used by both the GUI and CLI:
- `Set-ConservativeFirewall`
- `Set-FortressFirewall`
- `Reset-FirewallDefaults`
- `Show-FirewallProfileStatus`

### `SkjoldrGUI.ps1`
Windows Forms graphical interface.
- Mode selection buttons
- Live log window
- Active shield indicators

### `SkjoldrCLI.ps1`
Daemon-facing CLI for Auernyx Mk2 / Avars integration.
Accepts verbs and flags, outputs a JSON envelope on stdout.
See [Avars Integration](#avars--auernyx-mk2-integration) below.

---

## Requirements
- Windows 10 or 11
- PowerShell 5.x or later
- Administrator privileges
- Execution policy allowing local scripts (`RemoteSigned` recommended)

---

## Linux / Fedora Port (`SkjoldrCLI.py`)

A Python port of the CLI exists for Fedora/firewalld hosts — same 4-verb
contract and JSON envelope as `SkjoldrCLI.ps1`, so Mk2's `skjoldrFirewall.ts`
needs no code changes, only `addons.skjoldrFirewall.command` repointed at
this file instead of the `.ps1`. Uses firewalld's Python D-Bus client
(`firewall.client`), not scraped `firewall-cmd` text output.

**Requirements:** Fedora with `firewalld` + `python3-firewall` installed.
No sudo needed for `status`/`export`/`apply`/`restore` (desktop polkit
grants the active user firewalld management); `rfkill` operations in
`lockdown`/`unlock` also work without sudo via this host's `/dev/rfkill`
ACL — verify that holds on any new box before assuming it.

**Platform differences from the Windows version** — read before assuming parity:
- Windows' 3 fixed profiles (Domain/Private/Public) → whatever zone(s) are
  currently active on this box's interfaces (usually one)
- `fortress`'s "block all outbound except essentials" is approximated with a
  firewalld POLICY object, since nftables/firewalld has no per-executable
  outbound primitive like Windows' WFP (`-Program`) — see the Fortress Mode
  caveat above
- `apply --file` rules with `program` set (Windows per-exe rules) are reported
  **skipped** with an explicit reason, never silently dropped
- Snapshots are schema-tagged `v1-linux`, so a Windows snapshot can never be
  fed into `restore` here or vice versa — refused by construction

### Boot service (Linux port only)

`linux/install-boot-service.sh` installs `skjoldr-boot-apply.service`, which
reapplies the conservative profile at every boot. Root must never run a script
a normal user can edit, so the service uses a root-owned copy in
`/usr/local/libexec/skjoldr`, not this checkout:

```
# <commit> = the commit you reviewed, not whatever is on disk now
git show <commit>:linux/install-boot-service.sh | sha256sum
git show <commit>:SkjoldrCLI.py | sha256sum

pkexec bash -c 't=$(mktemp) && cat "$1" >"$t" && echo "$2  $t" | sha256sum -c && bash "$t" "$3" "$4"' _ \
  "$PWD/linux/install-boot-service.sh" <installer sha256> "$PWD/SkjoldrCLI.py" <CLI sha256>
```

- Both files are copied to root-owned files, checked, and only then used, so an
  edit made after your review stops the install.
- **On a new machine, first run `apply --profile conservative` from the
  checkout.** That saves the original firewall settings where `reset` and
  `unlock` look for them. If the boot service goes first, only the root copy
  has them, and the checkout would back up the already hardened firewall.
- Changes to the checkout do not reach the boot service until you install again.
- The root copy keeps its own `skjoldr-snapshots/` and never reads the one in
  the checkout. Run `reset`, `restore` and `unlock` from the checkout.
- A lockdown's policy is held by firewalld, not by a file. The boot service
  never removes it or reopens a locked zone.

### Lockdown Mode (Linux port only — no Windows equivalent)

Two extra verbs not present in `SkjoldrCLI.ps1`, added to answer a real gap:
fortress's port-based allowlist means it does **not** reliably stop a live
compromise, since most real C2/exfil traffic rides the same dns/https/ntp
ports fortress leaves open. Lockdown is the actual hard stop:

- **`lockdown`** — `rfkill block` on wifi + bluetooth (hardware/firmware-level;
  no process, port, or protocol can transmit through a blocked radio),
  best-effort `ip link set down` on every interface, a firewall policy
  with **zero** service exceptions (not even dns/https/ntp, unlike fortress),
  and firewalld's **panic mode**, which drops every packet. Panic mode is what
  cuts connections that were already open: firewalld accepts those before it
  looks at any policy. It also drops loopback traffic, so local services that
  talk over `127.0.0.1` pause until `unlock`.
  Short of pulling power — and unlike pulling power, the host keeps running,
  so anything logging locally (e.g. Feneris) keeps working throughout.
  If any layer fails, the rest are still applied and the command returns
  `"ok": false` with `lockdown_incomplete` and the list of failures. A refused
  link-down (normal without root) is listed under `links` but is not a failure,
  because panic mode has already cut that link's traffic.
- **`unlock`** — puts the firewall, links and radios back as they were just
  before `lockdown` (recorded in `skjoldr-snapshots/lockdown-state.json`), so
  custom rules survive and a radio or link that was off stays off. Traffic is
  only let through after the firewall is back. Needs no network to run, so
  recovery only requires local terminal access, never a second device.
- While locked down, `apply` and `restore` are refused with `locked_down` and
  exit code 3 (every other error exits 1). The boot service accepts code 3, so
  a reboot while locked logs the refusal instead of showing a failed service.
  Only `unlock` opens the box. After a reboot the lockdown policy still holds,
  but panic mode is gone (as are the old connections).
- **After a reboot while locked, Wi-Fi may reconnect**, because NetworkManager
  switches it back on. The lockdown policy is then what keeps the box cut off.
  If you suspect a break-in, leave the machine off or unplugged instead of
  relying on a reboot: malware can start again at boot, and malware with root
  can remove the firewall.
- **Unused zones stay open.** Lockdown closes the zones in use plus the default
  zone. If a connection is tied to some other zone and only comes up after a
  reboot while locked, that zone still accepts what its own rules allow.
- Every lockdown/unlock event is appended to `skjoldr-snapshots/lockdown-events.log`.
- **Caveat:** this also cuts off whatever invoked it — an SSH session, or an
  agent that needs its own network access (e.g. Claude Code reaching its API)
  — has no way to keep working through its own lockdown call. Trigger it
  knowing that, not as a background action.
- **Testing:** `python3 tests/test_lockdown.py` runs lockdown/unlock against a
  throwaway firewalld in its own network namespace with a fake `rfkill`. It
  needs no root and cannot reach the real firewall, links or radios. Real
  radios, real network cards and NetworkManager are **not** covered by it.

---

## Installation

1. Clone or download to a local directory:
   ```
   C:\Projects\skjoldr-firewall
   ```

2. Unblock scripts if downloaded as a ZIP:
   - Right-click each `.ps1` → **Properties** → check **Unblock**
   - Or from PowerShell (admin):
     ```powershell
     Get-ChildItem C:\Projects\skjoldr-firewall\*.ps1 | Unblock-File
     ```

3. Set execution policy if not already done:
   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

---

## GUI Usage

1. Open PowerShell as Administrator
2. Navigate to the project:
   ```powershell
   cd C:\Projects\skjoldr-firewall
   ```
3. Launch the GUI:
   ```powershell
   .\SkjoldrGUI.ps1
   ```

### Modes
**Conservative** — Blocks inbound, allows outbound. Recommended for daily use.

**Fortress** — Blocks everything except dns/https/ntp (port-based, not per-process — see caveat above). Use only when physically at the machine. Will break internet, apps, updates, and remote access.

**Reset All** — Restores default Windows Firewall settings and removes all Skjoldr-managed rules.

---

## Avars / Auernyx Mk2 Integration

Skjoldr registers as a module in the Auernyx Mk2 trunk via `SkjoldrCLI.ps1`. The daemon calls this script directly and parses its JSON output — no GUI required, no manual interaction.

### Wiring it up

In your Mk2 deployment's `config/auernyx.config.json`, add the Skjoldr addon block:

```json
"addons": {
  "skjoldrFirewall": {
    "enabled": true,
    "path": "C:\\Projects\\skjoldr-firewall",
    "json": true,
    "timeoutMs": 15000
  }
}
```

Mk2 auto-detects `SkjoldrCLI.ps1` in the configured path. No `command` override needed unless you move the script.

### What the CLI exposes

| Mk2 capability | CLI call |
|---|---|
| `skjoldrFirewallStatus` | `status --json` |
| `skjoldrFirewallExportBaseline` | `export --json` |
| `skjoldrFirewallApplyProfile` | `apply --profile <name> --json` |
| `skjoldrFirewallApplyRulesetFile` | `apply --file <path> --json` |
| `skjoldrFirewallRestoreBaseline` | `restore --snapshot <path> --json` |
| `skjoldrFirewallAdviseInboundRuleSets` | `status --json` (read basis for advice) |
| *(Linux port only)* lockdown | `lockdown --json` |
| *(Linux port only)* unlock | `unlock --json` |

All write operations go through Mk2's Tier 2 approval flow before the CLI is called — the daemon enforces governance, Skjoldr executes the approved action.

### Baseline snapshots

`export` writes a versioned snapshot to `.\skjoldr-snapshots\` and returns the file path and SHA-256 hash. Store both in Mk2 config or pass them back to `skjoldrFirewallRestoreBaseline`. Mk2 verifies the hash before calling `restore` — if the snapshot file has been altered, the restore is blocked.

```json
{
  "ok": true,
  "data": {
    "snapshot_path": "C:\\Projects\\skjoldr-firewall\\skjoldr-snapshots\\baseline-20260504-120000.json",
    "hash": "a3f2...",
    "exported_at": "2026-05-04T12:00:00.000Z"
  }
}
```

### Ruleset file format

For `apply --file`, provide a JSON file:

```json
{
  "profile": "conservative",
  "rules": [
    {
      "name": "SKJOLDR-Allow-SSH",
      "direction": "inbound",
      "action": "allow",
      "protocol": "TCP",
      "localPort": "22",
      "enabled": true
    }
  ]
}
```

Both `profile` and `rules` are optional — include either, both, or neither (though neither is a no-op).

**Linux only — `remoteMac`:** add `"remoteMac": "aa:bb:cc:dd:ee:ff"` to an inbound `allow` rule to accept that port only from one device's MAC address, instead of opening it zone-wide. It's applied as a firewalld rich rule with no address family, so it covers IPv4 and IPv6. MAC addresses don't cross routers, so nothing from off-LAN can match it. Invalid MACs, or `remoteMac` on any other kind of rule, are reported in `skipped` and not applied.

### Dry-run

Add `--dry-run` to any write verb to preview what would happen without touching the firewall. Mk2 uses this as a preflight check before the governed apply.

---

## Troubleshooting

### "Apply-ConservativeMode not recognized"
Both scripts must be in the same folder. Check that `SkjoldrGUI.ps1` contains:
```powershell
$core = Join-Path $PSScriptRoot "SkjoldrFirewall.ps1"
. $core
```

### Mk2 reports "Skjoldr command not configured/resolved"
- Confirm `addons.skjoldrFirewall.enabled` is `true` in `auernyx.config.json`
- Confirm `path` points to the directory containing `SkjoldrCLI.ps1`
- Confirm the scripts are unblocked (see Installation step 2)

### Mk2 reports "Skjoldr stdout was not valid JSON"
The CLI script outputs clean JSON with no extra text. If this error appears:
- Confirm you are running `SkjoldrCLI.ps1`, not `SkjoldrFirewall.ps1` or `SkjoldrGUI.ps1`
- Check that no other PowerShell profile script is outputting text on startup (`-NoProfile` should prevent this — Mk2 passes it automatically)

### Permission errors
All firewall operations require Administrator. Run the daemon with appropriate privileges or configure it to launch with elevation.

---

## Roadmap
- Per-profile configuration
- User-defined outbound allowlists
- Log viewer with filters
- Silent mode for sysadmin deployment

---

## Disclaimer
Skjoldr modifies Windows Firewall behavior directly. Test in a non-production environment before deploying. Fortress mode will interrupt network connectivity — only use it when you have physical access to the machine.
