#!/bin/sh
# Packs the kernel from a built image into the release's kernel artefact (issue #146):
#
#   scripts/karnartefakt.sh out/emergencycompany.raw release/ec-kernel-linux-amd64.tar.zst
#
# The artefact has the file karnversion (uname -r), uki.efi (the UKI from the ESP, with
# the kernel, our initrd and the kernel's command line) and modules/<version> (the modules
# from the root file system). Needs root: the image is mounted read-only via a
# loop device. Run by release.yml.
set -eu
raw=${1:?ange imagen}
ut=${2:?ange artefakten som ska skapas}
ut=$(realpath -m "$ut")

ESP_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b
ROOT_TYPE=4f68bce3-e8cd-4db1-96e7-fbcaf984b709

dev=$(losetup --show -f -P -r "$raw")
tmp=$(mktemp -d)
cleanup() {
	umount "$tmp/esp" 2>/dev/null || true
	umount "$tmp/root" 2>/dev/null || true
	losetup -d "$dev" 2>/dev/null || true
	rm -rf "$tmp"
}
trap cleanup EXIT INT TERM
udevadm settle 2>/dev/null || true

part() {
	lsblk -nlo PATH,PARTTYPE "$dev" | awk -v t="$1" 'tolower($2) == t { print $1; exit }'
}
esp=$(part $ESP_TYPE)
root=$(part $ROOT_TYPE)
[ -n "$esp" ] && [ -n "$root" ] || { echo "cannot find the ESP and the root partition in $raw" >&2; exit 1; }
mkdir -p "$tmp/esp" "$tmp/root" "$tmp/ut"
mount -o ro "$esp" "$tmp/esp"
mount -o ro "$root" "$tmp/root"

# The image has one kernel. More means that something changed in the build and that
# the artefact must be reviewed.
set -- "$tmp"/root/usr/lib/modules/*/
[ $# -eq 1 ] && [ -d "$1" ] || { echo "the image should have exactly one kernel under /usr/lib/modules, has $#" >&2; exit 1; }
kver=$(basename "$1")
set -- "$tmp"/esp/EFI/Linux/*"$kver"*.efi
[ $# -eq 1 ] && [ -f "$1" ] || { echo "the image should have exactly one UKI for $kver on the ESP, has $#" >&2; exit 1; }
uki=$1

printf '%s\n' "$kver" > "$tmp/ut/karnversion"
cp "$uki" "$tmp/ut/uki.efi"
mkdir -p "$tmp/ut/modules"
cp -a "$tmp/root/usr/lib/modules/$kver" "$tmp/ut/modules/"
# The version file first, so that the conductor reads it without unpacking the rest.
mkdir -p "$(dirname "$ut")"
tar -C "$tmp/ut" --owner=0 --group=0 -c karnversion uki.efi modules | zstd -T0 -10 -q -f -o "$ut"
echo "the kernel $kver: $(du -h "$ut" | cut -f1)"
