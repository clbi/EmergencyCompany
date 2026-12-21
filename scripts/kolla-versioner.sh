#!/bin/sh
# Jämför de låsta versionerna i Makefile, ci.yml och image/avbilder.txt med de
# senaste uppströms (ADR 0019) och skriver en tabell i Markdown över dem som
# har en nyare version. Skriver ingenting om allt är aktuellt. Kräver gh
# (inloggad), jq och skopeo.
#
#   scripts/kolla-versioner.sh
set -u
cd "$(dirname "$0")/.."

make_var() { sed -n "s/^$1 ?= *//p" Makefile | head -n1; }

rader=""
rad() { rader="$rader| $1 | \`$2\` | \`$3\` | $4 |
"; }

# Senaste release (tagg) i ett GitHub-repo.
senaste_release() {
    s=$(gh api "repos/$1/releases/latest" --jq .tag_name 2>/dev/null) || return 0
    echo "$s" | grep -xE 'v?[0-9][0-9A-Za-z.+-]*' || true
}

# Senaste commit på standardgrenen i ett GitHub-repo.
senaste_commit() {
    s=$(gh api "repos/$1/commits/HEAD" --jq .sha 2>/dev/null) || return 0
    echo "$s" | grep -xE '[0-9a-f]{40}' || true
}

kolla_release() { # namn repo låst
    s=$(senaste_release "$2")
    if [ -z "$s" ]; then
        rad "$1" "$3" "?" "kunde inte läsa https://github.com/$2/releases"
    elif [ "$s" != "$3" ]; then
        rad "$1" "$3" "$s" "https://github.com/$2/releases/tag/$s"
    fi
}

kolla_commit() { # namn repo låst
    s=$(senaste_commit "$2")
    if [ -z "$s" ]; then
        rad "$1" "$3" "?" "kunde inte läsa https://github.com/$2"
    elif [ "$s" != "$3" ]; then
        rad "$1" "$(echo "$3" | cut -c1-12)" "$(echo "$s" | cut -c1-12)" "https://github.com/$2/compare/$3...$s"
    fi
}

kolla_release restic restic/restic "$(make_var RESTIC_VERSION)"
kolla_release "wimboot (byt även WIMBOOT_SHA256)" ipxe/wimboot "$(make_var WIMBOOT_VERSION)"
kolla_commit socd clbi/ProxmoxSoc "$(make_var SOCD_VERSION)"
kolla_commit "CCCP-servern" clbi/CCCP-Server "$(make_var CCCP_SERVER_VERSION)"
kolla_commit "CCCP-granskningen" clbi/ComplianceCheckerCrossPlatform-CCCP "$(make_var CCCP_TOOL_VERSION)"
kolla_release "golangci-lint (ci.yml)" golangci/golangci-lint "$(sed -n 's/^ *version: *\(v[0-9.]*\)$/\1/p' .github/workflows/ci.yml | head -n1)"
kolla_release "rest-server (ci.yml)" restic/rest-server "$(sed -n 's/.*rest-server@\(v[0-9.]*\).*/\1/p' .github/workflows/ci.yml | head -n1)"

# Containeravbilder med versionstagg X.Y i image/avbilder.txt: finns en nyare
# X.Y? Patchversioner kommer med av sig själva när imagen byggs om.
grep -v '^[[:space:]]*#' image/avbilder.txt | while read -r ref; do
    case "$ref" in *:[0-9]*.[0-9]*) ;; *) continue ;; esac
    tagg=${ref##*:}
    case "$tagg" in *[!0-9.]*) continue ;; esac
    namn=${ref%:*}
    s=$(skopeo list-tags "docker://$namn" 2>/dev/null | jq -r '.Tags[]' | grep -E '^[0-9]+\.[0-9]+$' | sort -V | tail -n1)
    if [ -z "$s" ]; then
        echo "| $namn | \`$tagg\` | \`?\` | kunde inte läsa taggarna |"
    elif [ "$s" != "$tagg" ] && [ "$(printf '%s\n%s\n' "$tagg" "$s" | sort -V | tail -n1)" = "$s" ]; then
        echo "| $namn (image/avbilder.txt) | \`$tagg\` | \`$s\` | |"
    fi
done > /tmp/kolla-avbilder.$$
avbilder=$(cat /tmp/kolla-avbilder.$$)
rm -f /tmp/kolla-avbilder.$$

if [ -n "$rader$avbilder" ]; then
    echo "| Komponent | Låst | Senaste | Länk |"
    echo "|---|---|---|---|"
    printf '%s' "$rader"
    [ -n "$avbilder" ] && echo "$avbilder"
fi
exit 0
