#!/usr/bin/env bash
# Turn a fresh Ubuntu Server 26.04 VM into ATK01. Run inside the VM:
#
#   sudo bash setup.sh triagelab_atk01.pub
#
# Installs impacket and makes SSH accept only that key, only for the account the
# installer created. Safe to run again.
set -euo pipefail

readonly NAME=ATK01
readonly ADDRESS=10.200.200.71
readonly GATEWAY=10.200.200.1
readonly ACCOUNT=labops
readonly EXAMPLES=/usr/share/doc/python3-impacket/examples

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 1 ]] || die "usage: setup.sh <public key file>"
[[ $EUID -eq 0 ]] || die "run with sudo"
[[ "$(cat /sys/class/dmi/id/product_name)" == "Virtual Machine" ]] || die "this is not a Hyper-V VM"
[[ $(wc -l <"$1") -eq 1 ]] && grep -q '^ssh-ed25519 ' "$1" || die "not an ed25519 public key: $1"
home=$(getent passwd "$ACCOUNT" | cut -d: -f6)
[[ -n $home ]] || die "there is no account $ACCOUNT: create it in the Ubuntu installer"
ip -4 -o address show | grep -qF " $ADDRESS/24 " || die "this VM's address is not $ADDRESS/24"
[[ $(ip -4 route show default | awk '{print $3}') == "$GATEWAY" ]] || die "the default gateway is not $GATEWAY"

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y curl freerdp3-x11 openssh-server python3-impacket
for script in smbclient.py atexec.py; do
  [[ -f $EXAMPLES/$script ]] || die "python3-impacket did not install $EXAMPLES/$script, which stage.sh needs"
done

hostnamectl set-hostname "$NAME"
if grep -q '^127\.0\.1\.1' /etc/hosts; then
  sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$NAME/" /etc/hosts
else
  printf '127.0.1.1\t%s\n' "$NAME" >>/etc/hosts
fi

install -d -m 700 -o "$ACCOUNT" -g "$ACCOUNT" "$home/.ssh"
install -m 600 -o "$ACCOUNT" -g "$ACCOUNT" "$1" "$home/.ssh/authorized_keys"
# sshd takes the first value it reads, and the installer writes 50-cloud-init.conf.
cat >/etc/ssh/sshd_config.d/10-triagelab.conf <<CONF
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers $ACCOUNT
CONF
sshd -t
systemctl enable ssh
systemctl restart ssh

echo "$NAME is set up. SSH now takes only the key, as $ACCOUNT."
