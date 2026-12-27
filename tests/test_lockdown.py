#!/usr/bin/env python3
"""Sandbox tests for SkjoldrCLI.py lockdown/unlock.

Usage: python3 tests/test_lockdown.py [path/to/SkjoldrCLI.py]

Each scenario gets its own user + network + mount namespace, private D-Bus and
private firewalld, and a copy of the CLI. No root needed. The real firewall and
links are not reachable from there. rfkill is NOT namespaced by the kernel, so
it is replaced by a fake and /dev/rfkill is masked; a scenario refuses to start
if either is not in place.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve()
FAKE_RFKILL = '''#!/usr/bin/env python3
import json, os, subprocess, sys
p = os.environ["SANDBOX"] + "/radios.json"
r = json.load(open(p)); a = sys.argv[1:]
if a == ["--json"]:
    print(json.dumps({"rfkilldevices": [{"type": t, "soft": s, "hard": "unblocked"} for t, s in r.items()]}))
elif a[0] in ("block", "unblock"):
    if os.environ.get("RFKILL_FAIL"): sys.exit("rfkill: permission denied")
    r[{"wifi": "wlan"}.get(a[1], a[1])] = a[0] + "ed"
    json.dump(r, open(p, "w"))
    # Like the kernel: blocking wifi also takes the wifi link (w0) down.
    # NM_UP plays NetworkManager, which raises it again after an unblock.
    if a[1] == "wifi" and (a[0] == "block" or os.environ.get("NM_UP")):
        subprocess.run([os.environ["REAL_IP"], "link", "set", "w0", "down" if a[0] == "block" else "up"])
'''
# Stands in for running without root: changing a link is refused.
FAKE_IP = '''#!/bin/sh
if [ -n "$IP_DENY" ] && [ "$1 $2" = "link set" ]; then
  echo "RTNETLINK answers: Operation not permitted" >&2; exit 2
fi
if [ "$*" = "link set w0 up" ] && grep -q '"wlan": "blocked"' "$SANDBOX/radios.json"; then
  echo "RTNETLINK answers: Operation not possible due to RF-kill" >&2; exit 2
fi
exec %s "$@"
'''
BUS = '''<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN" "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>system</type><listen>unix:path=%s</listen><auth>EXTERNAL</auth><policy context="default">
<allow user="*"/><allow own="*"/><allow send_type="method_call"/><allow send_destination="*"/><allow receive_sender="*"/>
</policy></busconfig>'''
ZONE = "FedoraWorkstation"
PRINTER = 'rule source mac="aa:bb:cc:dd:ee:ff" port port="5353" protocol="udp" accept'


def check(cond, what):
    if not cond:
        raise AssertionError(what)


def out(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()


class Box:
    def __init__(self, root):
        self.root = root
        self.procs = []
        self.real_ip = shutil.which("ip")

    def start(self):
        r = self.root
        (r / "bin").mkdir()
        (r / "etc/zones").mkdir(parents=True)
        for name, body in (("rfkill", FAKE_RFKILL), ("ip", FAKE_IP % self.real_ip)):
            (r / "bin" / name).write_text(body)
            (r / "bin" / name).chmod(0o755)
        os.environ.update(PATH=f"{r}/bin:{os.environ['PATH']}", SANDBOX=str(r), REAL_IP=self.real_ip,
                          DBUS_SYSTEM_BUS_ADDRESS=f"unix:path={r}/bus")
        self.radios(wlan="unblocked", bluetooth="unblocked")
        subprocess.run(["mount", "--bind", "/dev/null", "/dev/rfkill"], check=Path("/dev/rfkill").exists())
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run/firewalld"], check=True)
        links = [i["ifname"] for i in json.loads(out("ip", "-j", "link"))]
        if links != ["lo"] or shutil.which("rfkill") != f"{r}/bin/rfkill":
            sys.exit("not isolated, refusing to run")
        for c in ("ip link set lo up", "ip link add d0 type dummy", "ip link set d0 up",
                  "ip link add d1 type dummy", "ip link add w0 type dummy", "ip link set w0 up"):
            subprocess.run(c.split(), check=True)
        (r / "bus.conf").write_text(BUS % f"{r}/bus")
        (r / "etc/firewalld.conf").write_text(
            f"DefaultZone={ZONE}\nCleanupOnExit=yes\nFirewallBackend=nftables\nLogDenied=off\n")
        self.spawn("dbus-daemon", f"--config-file={r}/bus.conf", "--nofork")
        self.wait(lambda: (r / "bus").exists(), "private D-Bus")
        self.firewalld()
        out("firewall-cmd", f"--zone={ZONE}", "--add-interface=d0")
        out("firewall-cmd", f"--zone={ZONE}", "--add-interface=w0")

    def firewalld(self):
        self.fw = self.spawn("firewalld", "--nofork", "--nopid", "--system-config",
                             f"{self.root}/etc", "--log-file", f"{self.root}/fw.log")
        self.wait(lambda: out("firewall-cmd", "--state") == "running", "private firewalld")

    def spawn(self, *cmd):
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        return p

    def wait(self, ready, what):
        end = time.time() + 15
        while time.time() < end:
            if ready():
                return
            time.sleep(0.1)
        raise RuntimeError(f"{what} did not start")

    def stop(self):
        for p in reversed(self.procs):
            p.kill()
            p.wait()

    def radios(self, **state):
        p = self.root / "radios.json"
        if state:
            p.write_text(json.dumps(state))
        return json.loads(p.read_text())

    def cli(self, *args, ok=True, error=None, **env):
        p = subprocess.run([sys.executable, str(self.root / "SkjoldrCLI.py"), *args, "--json"],
                           capture_output=True, text=True, timeout=30, env={**os.environ, **env})
        r = json.loads(p.stdout)
        check(r["ok"] is ok, f"{args}: expected ok={ok}, got {r}")
        # 3 = refused by a lockdown. The boot service accepts it, so nothing else may use it.
        want = 0 if ok else 3 if r["error_code"] == "locked_down" else 1
        check(p.returncode == want, f"{args}: exit code {p.returncode}, expected {want}")
        if error:
            check(r["error_code"] == error, f"{args}: expected {error}, got {r}")
        return r.get("data") or {}

    def links_up(self):
        return {i["ifname"] for i in json.loads(out("ip", "-j", "link")) if "UP" in i["flags"]} - {"lo"}

    def policies(self):
        return {p for p in out("firewall-cmd", "--get-policies").split() if p.startswith("skjoldr")}

    def firewall(self):
        """Everything unlock must put back, permanent and runtime."""
        return (out("firewall-cmd", "--permanent", f"--zone={ZONE}", "--list-all"),
                out("firewall-cmd", f"--zone={ZONE}", "--list-all"),
                out("firewall-cmd", "--get-log-denied"), out("firewall-cmd", "--query-panic"),
                self.policies())

    def like_citadel(self):
        """Conservative profile plus the MAC-scoped printer rule."""
        self.cli("apply", "--profile", "conservative")
        rules = self.root / "printer.json"
        rules.write_text(json.dumps({"rules": [{
            "name": "printer", "direction": "inbound", "action": "allow", "protocol": "udp",
            "localPort": "5353", "remoteMac": "aa:bb:cc:dd:ee:ff"}]}))
        self.cli("apply", "--file", str(rules))
        check(PRINTER in self.firewall()[0], "setup: printer rule missing")


class Peer:
    """An echo server in a second namespace, joined by a virtual cable."""
    def __init__(self, box):
        ns = box.spawn("unshare", "-n", "sleep", "60")
        host = os.readlink("/proc/self/ns/net")
        box.wait(lambda: os.readlink(f"/proc/{ns.pid}/ns/net") != host, "peer namespace")
        enter = ["nsenter", "-t", str(ns.pid), "-n"]
        for c in (["ip", "link", "add", "v0", "type", "veth", "peer", "name", "v1"],
                  ["ip", "link", "set", "v1", "netns", str(ns.pid)],
                  ["ip", "addr", "add", "10.8.0.1/24", "dev", "v0"], ["ip", "link", "set", "v0", "up"],
                  [*enter, "ip", "addr", "add", "10.8.0.2/24", "dev", "v1"],
                  [*enter, "ip", "link", "set", "v1", "up"]):
            subprocess.run(c, check=True)
        box.spawn(*enter, sys.executable, str(HERE), "--echo")
        box.wait(self.reachable, "echo server")

    def connect(self):
        return socket.create_connection(("10.8.0.2", 443), 2)

    def reachable(self):
        try:
            self.connect().close()
            return True
        except OSError:
            return False


def talks(conn):
    conn.settimeout(2)
    try:
        conn.sendall(b"x")
        return conn.recv(9) == b"x"
    except OSError:
        return False


# ── Scenarios ────────────────────────────────────────────────────────────────

def open_connection_is_cut_without_root(b):
    b.like_citadel()
    peer = Peer(b)
    conn = peer.connect()
    check(talks(conn), "setup: connection should work before lockdown")
    r = b.cli("lockdown", IP_DENY="1")
    check(r["links"]["v0"].startswith("failed"), "setup: link-down should have been refused")
    check(not talks(conn), "a connection opened before lockdown still works")
    check(not peer.reachable(), "a new connection got out during lockdown")
    b.cli("unlock", IP_DENY="1", NM_UP="1")
    check(peer.reachable(), "no traffic after unlock")


def policy_still_blocks_after_firewalld_restart(b):
    """Same as after a reboot: panic mode is gone, the policy has to hold."""
    b.like_citadel()
    before = b.firewall()
    peer = Peer(b)
    b.cli("lockdown", IP_DENY="1")
    b.fw.terminate()
    b.fw.wait()
    b.firewalld()
    check(out("firewall-cmd", "--query-panic") == "no", "setup: panic mode should be gone")
    check(not peer.reachable(), "traffic got out after a firewalld restart")
    b.cli("unlock", IP_DENY="1", NM_UP="1")
    check(peer.reachable(), "no traffic after unlock")
    check(b.firewall()[0] == before[0], "permanent zone not restored")


def unlock_restores_exactly_what_was_there(b):
    b.like_citadel()
    b.radios(wlan="unblocked", bluetooth="blocked")
    fw, links = b.firewall(), b.links_up()
    r = b.cli("lockdown")
    check(r["locked_down"], "not locked down")
    check(b.links_up() == set(), "a link is still up")
    check(set(b.radios().values()) == {"blocked"}, "a radio is still on")
    b.cli("lockdown")  # a second lockdown must not record the locked state
    b.cli("unlock")
    check(b.firewall() == fw, f"firewall changed:\n{fw}\n{b.firewall()}")
    check(b.links_up() == links, f"links changed: {links} -> {b.links_up()}")
    check(b.radios() == {"wlan": "unblocked", "bluetooth": "blocked"}, f"radios changed: {b.radios()}")


def fortress_comes_back_and_lockdown_wins_over_it(b):
    b.cli("apply", "--profile", "fortress")
    peer = Peer(b)  # port 443, which fortress allows
    b.cli("lockdown", IP_DENY="1")
    out("firewall-cmd", "--panic-off")  # leave only the two policies
    check(not peer.reachable(), "fortress's https exception overrides lockdown")
    b.cli("unlock", IP_DENY="1", NM_UP="1")
    check(b.policies() == {"skjoldr-fortress"}, f"policies after unlock: {b.policies()}")


def only_unlock_opens(b):
    unit = (HERE.parent.parent / "linux/install-boot-service.sh").read_text().splitlines()
    check("SuccessExitStatus=3" in unit, "the boot service does not accept the lockdown refusal")
    b.like_citadel()
    snap = b.cli("export")["snapshot_path"]
    fw = b.firewall()
    b.cli("unlock", ok=False, error="not_locked_down")
    check(b.firewall() == fw, "unlock without a lockdown changed the firewall")
    b.cli("lockdown")
    check(b.cli("status")["locked_down"], "status does not show the lockdown")
    locked = b.firewall()
    for p in ("reset", "conservative", "fortress"):
        b.cli("apply", "--profile", p, ok=False, error="locked_down")
    b.cli("apply", "--file", str(b.root / "printer.json"), ok=False, error="locked_down")
    b.cli("restore", "--snapshot", snap, ok=False, error="locked_down")
    check(b.firewall() == locked, "a refused command changed the firewall")
    b.cli("unlock")
    check(not b.cli("status")["locked_down"], "status still shows a lockdown")
    b.cli("apply", "--profile", "conservative")


def partial_lockdown_is_reported(b):
    b.like_citadel()
    fw = b.firewall()
    r = b.cli("lockdown", ok=False, error="lockdown_incomplete", RFKILL_FAIL="1")
    check(not r["locked_down"] and "radio:wifi" in r["failures"], f"failure not reported: {r}")
    check(out("firewall-cmd", "--query-panic") == "yes", "firewall layer skipped")
    check(b.links_up() == set(), "link layer skipped")
    b.cli("unlock")
    check(b.firewall() == fw, "firewall not restored")


def firewalld_down_still_cuts_radios_and_links(b):
    b.like_citadel()
    fw = b.firewall()
    b.fw.terminate()
    b.fw.wait()
    r = b.cli("lockdown", ok=False, error="lockdown_incomplete")
    check("firewalld" in r["failures"], f"firewall failure not reported: {r}")
    check(b.links_up() == set(), "a link is still up")
    check(set(b.radios().values()) == {"blocked"}, "a radio is still on")
    b.cli("unlock", ok=False, error="firewalld_unavailable")
    b.firewalld()
    out("firewall-cmd", f"--zone={ZONE}", "--add-interface=d0")
    out("firewall-cmd", f"--zone={ZONE}", "--add-interface=w0")
    b.cli("unlock")
    check(b.firewall() == fw, f"firewall changed:\n{fw}\n{b.firewall()}")
    check(b.links_up() == {"d0", "w0"}, f"links: {b.links_up()}")


def damaged_state_file_stays_locked(b):
    b.like_citadel()
    b.cli("lockdown")
    state = b.root / "skjoldr-snapshots/lockdown-state.json"
    state.write_text("{broken")
    b.cli("unlock", ok=False, error="invalid_lockdown_state")
    check(out("firewall-cmd", "--query-panic") == "yes", "opened without a readable state")
    state.rename(state.with_suffix(".bad"))
    b.cli("unlock")
    check(b.policies() == set() and out("firewall-cmd", "--query-panic") == "no", "still locked")


def radios_go_off_before_firewalld_is_needed(b):
    """A hung firewalld (or a password prompt) must not keep the radio on."""
    b.like_citadel()
    os.kill(b.fw.pid, signal.SIGSTOP)
    p = b.spawn(sys.executable, str(b.root / "SkjoldrCLI.py"), "lockdown", "--json")
    time.sleep(6)
    check(set(b.radios().values()) == {"blocked"}, "radios still on while firewalld hangs")
    check(b.links_up() == set(), "links still up while firewalld hangs")
    os.kill(b.fw.pid, signal.SIGCONT)
    p.wait(40)


def failed_unlock_does_not_block_apply(b):
    b.like_citadel()
    b.cli("lockdown")
    b.cli("unlock", ok=False, error="unlock_incomplete", RFKILL_FAIL="1")
    check(not b.cli("status")["locked_down"], "firewall is open but status says locked down")
    b.cli("apply", "--profile", "conservative")
    fw = b.firewall()
    b.cli("unlock")  # the rerun finishes the radios and leaves the firewall alone
    check(b.radios()["wlan"] == "unblocked" and "w0" in b.links_up(), "radio or link not back")
    check(b.firewall() == fw, "rerun changed the firewall")


def unsaved_state_keeps_the_rules(b):
    b.like_citadel()
    # A directory in the way makes the state file impossible to write.
    blocker = b.root / "skjoldr-snapshots/lockdown-state.tmp"
    blocker.mkdir()
    r = b.cli("lockdown", ok=False, error="lockdown_incomplete")
    check("save_state" in r["failures"], f"failure not reported: {r}")
    check(out("firewall-cmd", "--query-panic") == "yes", "traffic not cut")
    check(PRINTER in b.firewall()[0], "rules wiped although they were not saved")
    b.cli("unlock")
    check(PRINTER in b.firewall()[0] and not b.policies(), "rules lost by unlock")


def manual_panic_mode_is_not_a_lockdown(b):
    b.radios(wlan="unblocked", bluetooth="blocked")
    out("firewall-cmd", "--panic-on")
    links = b.links_up()
    b.cli("unlock", ok=False, error="not_locked_down")
    check(b.radios()["bluetooth"] == "blocked" and b.links_up() == links, "unlock changed radios or links")


def every_zone_is_closed_and_comes_back(b):
    """w0 in its own zone, with the openings a plain zone reset would miss."""
    b.cli("apply", "--profile", "conservative")
    out("firewall-cmd", f"--zone={ZONE}", "--remove-interface=w0")
    for perm in ([], ["--permanent"]):
        for opt in ("--add-source-port=5000/udp", "--add-forward-port=port=80:proto=tcp:toport=8080"):
            out("firewall-cmd", *perm, "--zone=work", opt)
    out("firewall-cmd", "--zone=work", "--add-interface=w0")
    show = ("firewall-cmd", "--permanent", "--zone=work", "--list-all")
    before = out(*show)
    check("5000" in before and "8080" in before, "setup: work zone")
    b.cli("lockdown")
    during = out(*show)
    check("5000" not in during and "8080" not in during and "ssh" not in during, f"still open: {during}")
    b.cli("unlock")
    check(out(*show) == before, "work zone not restored")


def retry_does_not_mistake_its_own_panic_mode(b):
    b.like_citadel()
    b.cli("lockdown")
    state = b.root / "skjoldr-snapshots/lockdown-state.json"
    s = json.loads(state.read_text())
    # As left by a first try that got panic mode on, then failed.
    s["firewall"] = None
    s.pop("panic_mode", None)
    state.write_text(json.dumps(s))
    out("firewall-cmd", "--permanent", "--delete-policy=skjoldr-lockdown")
    out("firewall-cmd", "--reload")
    b.cli("lockdown")
    b.cli("unlock")
    check(out("firewall-cmd", "--query-panic") == "no", "unlocked, but panic mode is still on")


def untouched_empty_zone_is_not_reset(b):
    """An already empty DROP zone looks locked, but lockdown never touched it."""
    b.cli("apply", "--profile", "conservative")
    for s in ("dhcpv6-client", "samba-client"):
        out("firewall-cmd", "--permanent", f"--zone={ZONE}", f"--remove-service={s}")
    out("firewall-cmd", "--reload")
    before = b.firewall()[0]
    (b.root / "skjoldr-snapshots/lockdown-state.tmp").mkdir()
    b.cli("lockdown", ok=False, error="lockdown_incomplete")
    b.cli("lockdown", ok=False, error="lockdown_incomplete")
    b.cli("unlock")
    check(b.firewall()[0] == before, f"zone was reopened: {b.firewall()[0]}")


def unlock_without_state_can_be_rerun(b):
    b.like_citadel()
    b.cli("lockdown")
    (b.root / "skjoldr-snapshots/lockdown-state.json").unlink()
    b.cli("unlock", ok=False, error="unlock_incomplete", RFKILL_FAIL="1")
    b.cli("unlock")
    check(b.radios()["wlan"] == "unblocked" and {"d0", "w0"} <= b.links_up(), "rerun did not finish")


def partial_unlock_leaves_no_old_record(b):
    """What changed after an incomplete unlock must survive the next lockdown."""
    b.like_citadel()
    snaps = b.root / "skjoldr-snapshots"
    b.cli("lockdown")
    b.cli("unlock", ok=False, error="unlock_incomplete", IP_DENY="1")  # links refused
    b.radios(wlan="unblocked", bluetooth="blocked")
    out("firewall-cmd", "--permanent", f"--zone={ZONE}", "--add-port=9999/tcp")
    out("firewall-cmd", "--reload")
    before = b.firewall()
    check("9999" in before[0] and before[3] == "no", "setup")
    (snaps / "lockdown-state.tmp").mkdir()  # nothing can be saved
    b.cli("lockdown", ok=False, error="lockdown_incomplete")
    (snaps / "lockdown-state.tmp").rmdir()
    b.cli("unlock", ok=False, error="unlock_incomplete", IP_DENY="1")
    check(b.firewall()[0] == before[0], f"newer rule lost: {b.firewall()[0]}")
    b.radios(wlan="unblocked", bluetooth="blocked")
    b.cli("lockdown")
    b.cli("unlock")
    check(b.firewall() == before, f"firewall changed: {before} -> {b.firewall()}")
    check(b.radios()["bluetooth"] == "blocked", "unlock switched on a radio that was off")
    check({"d0", "w0"} <= b.links_up(), "a link the first unlock missed did not come back")


def unsaved_lockdown_can_be_finished(b):
    b.like_citadel()
    before = b.firewall()
    tmp = b.root / "skjoldr-snapshots/lockdown-state.tmp"
    tmp.mkdir()
    b.cli("lockdown", ok=False, error="lockdown_incomplete")
    tmp.rmdir()
    b.cli("lockdown")
    check(PRINTER not in b.firewall()[0], "zone still open after the retry")
    b.cli("unlock")
    check(b.firewall() == before, f"firewall changed: {before} -> {b.firewall()}")
    check(set(b.radios().values()) == {"unblocked"}, "a radio stayed off")
    check({"d0", "w0"} <= b.links_up(), "a link stayed down")


def unsaved_lockdown_after_partial_unlock_can_be_finished(b):
    """The record left by the unlock must not pass for one of this lockdown."""
    b.like_citadel()
    before = b.firewall()
    b.cli("lockdown")
    b.cli("unlock", ok=False, error="unlock_incomplete", RFKILL_FAIL="1")
    tmp = b.root / "skjoldr-snapshots/lockdown-state.tmp"
    tmp.mkdir()
    b.cli("lockdown", ok=False, error="lockdown_incomplete")
    tmp.rmdir()
    b.cli("lockdown")
    b.cli("unlock")
    check(b.firewall() == before, f"firewall changed: {before} -> {b.firewall()}")
    check(set(b.radios().values()) == {"unblocked"}, "a radio stayed off")
    check({"d0", "w0"} <= b.links_up(), "a link stayed down")


SCENARIOS = [unsaved_lockdown_after_partial_unlock_can_be_finished,
             partial_unlock_leaves_no_old_record, unsaved_lockdown_can_be_finished,
             retry_does_not_mistake_its_own_panic_mode, untouched_empty_zone_is_not_reset,
             unlock_without_state_can_be_rerun,
             radios_go_off_before_firewalld_is_needed, failed_unlock_does_not_block_apply,
             unsaved_state_keeps_the_rules, manual_panic_mode_is_not_a_lockdown,
             every_zone_is_closed_and_comes_back,
             open_connection_is_cut_without_root, policy_still_blocks_after_firewalld_restart,
             unlock_restores_exactly_what_was_there, fortress_comes_back_and_lockdown_wins_over_it,
             only_unlock_opens, partial_lockdown_is_reported,
             firewalld_down_still_cuts_radios_and_links, damaged_state_file_stays_locked]


def echo_server():
    def serve(c):
        while d := c.recv(9):
            c.sendall(d)
    s = socket.create_server(("10.8.0.2", 443))
    while True:
        threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()


def inside(name, root):
    box = Box(Path(root))
    try:
        box.start()
        {f.__name__: f for f in SCENARIOS}[name](box)
    except AssertionError as e:
        sys.exit(f"{e}")
    finally:
        box.stop()


def main():
    cli = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE.parent.parent / "SkjoldrCLI.py"
    print(f"testing {cli}")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="skjoldr-test-") as tmp:
        runs = []
        for f in SCENARIOS:
            root = Path(tmp) / f.__name__
            root.mkdir()
            shutil.copy(cli, root / "SkjoldrCLI.py")
            runs.append((f.__name__, subprocess.Popen(
                ["timeout", "-k", "5", "60", "unshare", "-Urnm", sys.executable, str(HERE),
                 "--inside", f.__name__, str(root)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)))
        for name, p in runs:
            text = p.communicate()[0].strip()
            failed += p.returncode != 0
            print(f"{'PASS' if p.returncode == 0 else 'FAIL'}  {name}" + (f"\n      {text[-600:]}" if p.returncode else ""))
    print(f"{len(runs) - failed} of {len(runs)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["--echo"]:
        echo_server()
    elif sys.argv[1:2] == ["--inside"]:
        inside(sys.argv[2], sys.argv[3])
    else:
        sys.exit(main())
