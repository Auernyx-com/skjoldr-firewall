# Lockdown/unlock in a Fedora VM, 2026-12-26

Code: `a3dbedc`. Fedora 44 Cloud image (signature and checksum verified), kernel
6.19.10-300.fc44, firewalld 2.4.4, NetworkManager 1.56.1, SELinux enforcing.
FedoraWorkstation zone and Fedora's desktop firewall permissions. A normal user
in the `wheel` group, logged in on the VM's own screen, ran the commands unless
"root" is stated. One virtual cable, simulated Wi-Fi (`mac80211_hwsim`, WPA2, own
access point) and a simulated Bluetooth adapter, all on the real kernel radio
switch. Commands went through a QEMU channel, not the network.

| # | Test | Result |
|---|---|---|
| 1 | Conservative profile, printer MAC rule, open port 8080, boot service installed with the README command, reboot | PASS: service succeeded, rules still there |
| 2 | `lockdown` with a connection open on cable and on Wi-Fi | PASS: no more data on either, nothing new in or out, both radios blocked |
| 3 | `apply` (reset, conservative, file) and `restore` while locked | PASS: all refused with exit code 3, firewall unchanged |
| 4 | Reboot while locked | **PARTLY**: policy held, no test connection got in or out, boot service logged the refusal (code 3) and no unit failed. **Wi-Fi came back on**, see below |
| 5 | `unlock` | PASS: firewall, radios and traffic as in test 1; a second `unlock` changes nothing |
| 6 | Reboot after unlock | **PARTLY**: service, firewall and traffic as in test 1. **Bluetooth was off**, see below |
| 7 | `lockdown` and `unlock` as root | PASS: links really went down and came back. The firewall comparison first failed because it ran before Wi-Fi had reconnected; repeated after a wait, identical |
| 8 | Wi-Fi already off before `lockdown` | PASS: still off after `unlock`, Bluetooth back on |

## Test 4: Wi-Fi comes back on after a reboot while locked
systemd restored the Wi-Fi block at boot. Then NetworkManager switched Wi-Fi on
again, because its own saved setting (`WirelessEnabled=true`) still said on, and
it joined the network. Bluetooth stayed blocked.

A packet recording on the cable, made outside the VM, showed the locked box still
sending: IGMP and ICMPv6 multicast reports while shutting down, and a DHCP request
and ARP after the boot. The firewall policy does not stop those.

**Accepted, 2026-12-27:** the firewall policy still blocks connections, so this only
matters if firewalld also fails to start (not tested). README has a note.

Possible extra layer, tried by hand, not in the code: after `lockdown`, also run `nmcli radio wifi off`
and `nmcli networking off` (allowed without root). The cable link went down, both
radios stayed blocked after the reboot, and the recording showed no packet sent by
the VM. `nmcli networking on`, `nmcli radio wifi on` and `unlock` brought back
everything.

## Test 6: Bluetooth off after the reboot
systemd's saved Bluetooth setting still said "blocked". Not reproduced: in later
runs the saved setting was correct within 5 seconds of `unlock`. Cause not found.

## Not tested
Real Wi-Fi and Bluetooth hardware and drivers, Citadel's kernel (7.3.11), and a
Wi-Fi reconnect without help: the simulated access point shares the radio switch
and had to be restarted once (test 7).
