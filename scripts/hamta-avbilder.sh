#!/bin/sh
# Hämtar containeravbilderna i en lista till zstd-komprimerade docker-arkiv,
# som värdagenten läser in med `podman load` (#18).
#
#   scripts/hamta-avbilder.sh image/avbilder.txt out/avbilder
#
# Filnamnet är referensen med / : @ utbytta mot _, samma regel som
# runtime.ArchiveName. Arkiv som redan finns hämtas inte igen.
set -eu
list=$1
dir=$2
mkdir -p "$dir"
grep -v '^[[:space:]]*#' "$list" | while read -r ref; do
    [ -n "$ref" ] || continue
    name=$(printf '%s' "$ref" | tr '/:@' '___').tar.zst
    if [ -s "$dir/$name" ]; then
        echo "finns redan: $ref"
        continue
    fi
    echo "hämtar $ref"
    tmp=$(mktemp -d)
    skopeo copy --quiet --override-os linux --override-arch amd64 \
        "docker://$ref" "docker-archive:$tmp/avbild.tar:$ref"
    zstd -q -T0 -19 --rm "$tmp/avbild.tar" -o "$dir/$name.tmp"
    mv "$dir/$name.tmp" "$dir/$name"
    rm -rf "$tmp"
done
