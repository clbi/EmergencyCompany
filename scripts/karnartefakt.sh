#!/bin/sh
# Packar kärnan ur en byggd image till releasens kärnartefakt (issue #146):
#
#   scripts/karnartefakt.sh out/emergencycompany.raw release/ec-karna-linux-amd64.tar.zst
#
# Artefakten har filen karnversion (uname -r), uki.efi (UKI:n från ESP, med
# kärnan, vår initrd och kärnans kommandorad) och modules/<version> (modulerna
# från rotfilsystemet). Kräver root: imagen monteras skrivskyddad via en
# loop-enhet. Körs av release.yml.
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
[ -n "$esp" ] && [ -n "$root" ] || { echo "hittar inte ESP och rotpartitionen i $raw" >&2; exit 1; }
mkdir -p "$tmp/esp" "$tmp/root" "$tmp/ut"
mount -o ro "$esp" "$tmp/esp"
mount -o ro "$root" "$tmp/root"

# Imagen har en kärna. Fler betyder att något ändrats i bygget och att
# artefakten måste ses över.
set -- "$tmp"/root/usr/lib/modules/*/
[ $# -eq 1 ] && [ -d "$1" ] || { echo "imagen ska ha exakt en kärna under /usr/lib/modules, har $#" >&2; exit 1; }
kver=$(basename "$1")
set -- "$tmp"/esp/EFI/Linux/*"$kver"*.efi
[ $# -eq 1 ] && [ -f "$1" ] || { echo "imagen ska ha exakt en UKI för $kver på ESP, har $#" >&2; exit 1; }
uki=$1

printf '%s\n' "$kver" > "$tmp/ut/karnversion"
cp "$uki" "$tmp/ut/uki.efi"
mkdir -p "$tmp/ut/modules"
cp -a "$tmp/root/usr/lib/modules/$kver" "$tmp/ut/modules/"
# Versionsfilen först, så att dirigenten läser den utan att packa upp resten.
mkdir -p "$(dirname "$ut")"
tar -C "$tmp/ut" --owner=0 --group=0 -c karnversion uki.efi modules | zstd -T0 -10 -q -f -o "$ut"
echo "kärnan $kver: $(du -h "$ut" | cut -f1)"
