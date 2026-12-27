#!/usr/bin/env bash
# Install the Skjoldr boot service so that root runs only root-owned files.
#
#   pkexec bash /path/to/linux/install-boot-service.sh <sha256 of SkjoldrCLI.py>
#
# Copies the SkjoldrCLI.py from this checkout to /usr/local/libexec/skjoldr,
# points skjoldr-boot-apply.service at the copy, and starts it once. Editing
# the checkout afterwards changes nothing for root: run this again to update.
#
# The sha256 pins the exact file that was reviewed. It is checked on the
# root-owned copy, so the file can't be swapped between check and install.
#
# Lockdown state is not shared through files. The root copy keeps its own
# skjoldr-snapshots/ next to itself and never reads the one in the checkout.
# What both sides see is the skjoldr-lockdown policy inside firewalld.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin
umask 022

DEST=/usr/local/libexec/skjoldr
CLI=$DEST/SkjoldrCLI.py
UNIT_DIR=/etc/systemd/system
UNIT=skjoldr-boot-apply.service
SOURCE=$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")/../SkjoldrCLI.py

die() { echo "FAILED: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "must run as root (use pkexec)"
[[ ${1:-} =~ ^[0-9a-f]{64}$ ]] || die "usage: install-boot-service.sh <sha256 of SkjoldrCLI.py>"

new_cli='' new_unit=''
trap 'rm -f -- "$new_cli" "$new_unit"' EXIT

# 1. Copy first, then check the copy. Nothing live changes until it matches.
install -d -o root -g root -m 0755 "$DEST"
new_cli=$(mktemp "$DEST/.new.XXXXXX")
cat -- "$SOURCE" > "$new_cli"
actual=$(sha256sum < "$new_cli")
actual=${actual%% *}
[[ $actual == "$1" ]] || die "SkjoldrCLI.py is $actual, expected $1. Nothing was installed."

# 2. The unit. -I makes Python ignore user packages and PYTHON* variables;
#    ProtectHome hides /home, so the service can't use a file from there.
new_unit=$(mktemp "$UNIT_DIR/.skjoldr.XXXXXX")
cat > "$new_unit" <<UNIT_END
[Unit]
Description=Skjoldr Firewall — reassert conservative profile on boot
After=firewalld.service network-online.target
Wants=firewalld.service network-online.target

[Service]
Type=oneshot
User=root
ProtectHome=yes
ExecStart=/usr/bin/python3 -I $CLI apply --profile conservative --json

[Install]
WantedBy=multi-user.target
UNIT_END

# 3. Put both in place, script before the unit that needs it.
chmod 0755 "$new_cli"
chmod 0644 "$new_unit"
mv -fT -- "$new_cli" "$CLI"
mv -fT -- "$new_unit" "$UNIT_DIR/$UNIT"
restorecon -F "$DEST" "$CLI" "$UNIT_DIR/$UNIT"
systemctl daemon-reload
systemctl enable "$UNIT"

# 4. Start it once, as a boot would.
systemctl start "$UNIT" || {
    journalctl -u "$UNIT" -n 15 --no-pager >&2 || true
    die "files are installed, but the service did not start (log above)"
}

echo "Installed $CLI"
echo "sha256 $actual"
systemctl show "$UNIT" -p ExecStart -p Result -p ExecMainStatus
namei -l "$CLI" "$UNIT_DIR/$UNIT"
