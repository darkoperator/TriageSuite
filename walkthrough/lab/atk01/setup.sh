#!/usr/bin/env bash
# Turn a fresh Debian 13 VM into ATK01. Run inside the VM as root, while its
# setup adapter still reaches the internet:
#
#   bash setup.sh <MAC address of the TriageLab adapter>
#
# Then reboot: the adapter gets its new name, lab0, at boot.
set -euo pipefail

readonly NAME=ATK01
readonly ADDRESS=203.0.113.7/24
readonly LAB_IF=lab0

die() { echo "error: $*" >&2; exit 1; }

[[ $# -eq 1 ]] || die "usage: setup.sh <MAC address of the TriageLab adapter>"
[[ $EUID -eq 0 ]] || die "run as root"
[[ "$(cat /sys/class/dmi/id/product_name)" == "Virtual Machine" ]] || die "this is not a Hyper-V VM"

# Hyper-V prints 00155D010203; Linux wants 00:15:5d:01:02:03.
mac=${1//[-:]/}
mac=${mac,,}
[[ $mac =~ ^[0-9a-f]{12}$ ]] || die "not a MAC address: $1"
mac=$(sed 's/../&:/g; s/:$//' <<<"$mac")
grep -qix "$mac" /sys/class/net/*/address || die "no adapter has the MAC address $mac"

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y curl freerdp3-x11 ifupdown python3-impacket

hostnamectl set-hostname "$NAME"
if grep -q '^127\.0\.1\.1' /etc/hosts; then
  sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$NAME/" /etc/hosts
else
  printf '127.0.1.1\t%s\n' "$NAME" >>/etc/hosts
fi

# A name tied to the MAC address: the kernel's eth0 and eth1 can swap once the
# setup adapter is removed.
cat >/etc/systemd/network/10-triagelab.link <<LINK
[Match]
MACAddress=$mac

[Link]
Name=$LAB_IF
LINK
update-initramfs -u

cat >/etc/network/interfaces.d/triagelab <<INTERFACE
auto $LAB_IF
iface $LAB_IF inet static
    address $ADDRESS
INTERFACE

echo "$NAME is set up. Reboot it before going on."
