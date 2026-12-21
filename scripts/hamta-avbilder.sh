#!/bin/sh
# Downloads the container images in a list to zstd-compressed docker archives,
# which the host agent loads with `podman load` (#18).
#
#   scripts/hamta-avbilder.sh image/avbilder.txt out/avbilder
#
# The file name is the reference with / : @ replaced by _, the same rule as
# runtime.ArchiveName. Archives that already exist are not downloaded again.
set -eu
list=$1
dir=$2
mkdir -p "$dir"
grep -v '^[[:space:]]*#' "$list" | while read -r ref; do
    [ -n "$ref" ] || continue
    name=$(printf '%s' "$ref" | tr '/:@' '___').tar.zst
    if [ -s "$dir/$name" ]; then
        echo "already exists: $ref"
        continue
    fi
    echo "downloading $ref"
    tmp=$(mktemp -d)
    skopeo copy --quiet --override-os linux --override-arch amd64 \
        "docker://$ref" "docker-archive:$tmp/avbild.tar:$ref"
    zstd -q -T0 -19 --rm "$tmp/avbild.tar" -o "$dir/$name.tmp"
    mv "$dir/$name.tmp" "$dir/$name"
    rm -rf "$tmp"
done
