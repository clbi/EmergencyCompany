#!/bin/sh
# Creates the release's SBOM in CycloneDX (ADR 0038). Run by "make sbom":
#
#   scripts/sbom.sh out/emergencycompany.raw release release/ec-sbom.cdx.json [flags for ec-release sbom]
#
# Scans the image's root file system, the initrd's package list, the container
# images in image/avbilder.txt and ec-usb and ec-export in the release directory with
# Syft, and puts the scans together with ec-release. Needs root: the image is
# mounted read-only via a loop device.
set -eu
raw=${1:?give the image}
release=${2:?give the directory with ec-usb and ec-export}
out=${3:?give the file to create}
shift 3
syft=out/tools/syft
images=out/avbilder
initrd=out/initrd.dpkg-status
ROOT_TYPE=4f68bce3-e8cd-4db1-96e7-fbcaf984b709
export SYFT_CHECK_FOR_APP_UPDATE=false

tmp=$(mktemp -d)
cleanup() {
	umount "$tmp/root" 2>/dev/null || true
	rm -rf --one-file-system "$tmp"
}
trap cleanup EXIT INT TERM

# scan NAME SOURCE [flags]: writes $tmp/NAME.json. The kernel is covered by Ubuntu's
# packages; Syft would otherwise also list every kernel module, most without a version.
scan() {
	name=$1 source=$2
	shift 2
	echo "scanning $name"
	"$syft" scan "$source" -q --select-catalogers=-linux-kernel-cataloger -o "cyclonedx-json@1.6=$tmp/$name.json" "$@"
}

# The image: Ubuntu's packages, our programs and the services' root directory.
mkdir "$tmp/root"
offset=$(sfdisk -J "$raw" | jq --arg t "$ROOT_TYPE" \
	'.partitiontable | (.sectorsize // 512) as $s | .partitions[] | select(.type | ascii_downcase == $t) | .start * $s')
[ -n "$offset" ] || { echo "cannot find the root partition in $raw" >&2; exit 1; }
mount -o "ro,loop,offset=$offset" "$raw" "$tmp/root"
scan usb-image "dir:$tmp/root" --exclude './usr/lib/emergencycompany/images/**'
grep -q '"pkg:deb/ubuntu/' "$tmp/usb-image.json" || { echo "no Ubuntu packages found in the image" >&2; exit 1; }

# The initrd has no package database of its own; mkosi.postinst saves it.
mkdir -p "$tmp/initrd/var/lib/dpkg" "$tmp/initrd/etc"
cp "$initrd" "$tmp/initrd/var/lib/dpkg/status"
cp "$tmp/root/usr/lib/os-release" "$tmp/initrd/etc/os-release"
scan initrd "dir:$tmp/initrd"

scan technician-tools "dir:$release" --exclude './*.zst*'
set -- "$@" -part "usb-image=$tmp/usb-image.json" -part "initrd=$tmp/initrd.json" \
	-part "technician-tools=$tmp/technician-tools.json"

# The container images, with the file names from scripts/hamta-avbilder.sh.
for ref in $(grep -v '^[[:space:]]*#' image/avbilder.txt); do
	name=$(printf '%s' "$ref" | tr '/:@' '___')
	zstd -q -d -f "$images/$name.tar.zst" -o "$tmp/image.tar"
	id=$(tar -xOf "$tmp/image.tar" manifest.json | jq -r '.[0].Config' | sed 's/\.json$//; s/^sha256://')
	scan "$name" "docker-archive:$tmp/image.tar"
	set -- "$@" -container "$ref=sha256:$id=$tmp/$name.json"
done

bin/ec-release sbom -out "$out" "$@"
