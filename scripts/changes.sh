#!/bin/sh
# Writes what is new in a release and the ones before it as JSON, newest first,
# for the signed version file (ADR 0033). It is run from the commit the release
# is built from, with the tags fetched. Needs git and jq.
#
#   scripts/changes.sh v2026.12.23 > changes.json
set -eu
new=$1
# The version file is sent to the hosts in a header, so it must stay small.
releases=10 lines=30 width=200

tags=$(git tag --merged HEAD --list 'v[0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]*' | grep -vxF "$new" | sort -rV | head -n "$releases")
cur=HEAD name=$new
{
    for prev in $tags; do
        git log --first-parent --format=%s "$prev..$cur" | jq -R . | jq -cs --arg v "$name" --argjson n "$lines" --argjson w "$width" \
            '{version: $v, changes: (map(.[:$w]) | if length > $n then .[:$n] + ["and \(length - $n) more"] else . end)}'
        cur=$prev name=$prev
    done
} | jq -s .
