#!/bin/sh
# Compares the pinned versions in Makefile, ci.yml and image/avbilder.txt with the
# latest upstream (ADR 0019) and writes a Markdown table of those that
# have a newer version. Writes nothing if everything is current. Needs gh
# (signed in), jq and skopeo.
#
#   scripts/kolla-versioner.sh
set -u
cd "$(dirname "$0")/.."

make_var() { sed -n "s/^$1 ?= *//p" Makefile | head -n1; }

rader=""
rad() { rader="$rader| $1 | \`$2\` | \`$3\` | $4 |
"; }

# Latest release (tag) in a GitHub repo.
senaste_release() {
    s=$(gh api "repos/$1/releases/latest" --jq .tag_name 2>/dev/null) || return 0
    echo "$s" | grep -xE 'v?[0-9][0-9A-Za-z.+-]*' || true
}

# Latest commit on the default branch in a GitHub repo.
senaste_commit() {
    s=$(gh api "repos/$1/commits/HEAD" --jq .sha 2>/dev/null) || return 0
    echo "$s" | grep -xE '[0-9a-f]{40}' || true
}

kolla_release() { # name repo pinned
    s=$(senaste_release "$2")
    if [ -z "$s" ]; then
        rad "$1" "$3" "?" "could not read https://github.com/$2/releases"
    elif [ "$s" != "$3" ]; then
        rad "$1" "$3" "$s" "https://github.com/$2/releases/tag/$s"
    fi
}

kolla_commit() { # name repo pinned
    s=$(senaste_commit "$2")
    if [ -z "$s" ]; then
        rad "$1" "$3" "?" "could not read https://github.com/$2"
    elif [ "$s" != "$3" ]; then
        rad "$1" "$(echo "$3" | cut -c1-12)" "$(echo "$s" | cut -c1-12)" "https://github.com/$2/compare/$3...$s"
    fi
}

kolla_release restic restic/restic "$(make_var RESTIC_VERSION)"
kolla_release "wimboot (also change WIMBOOT_SHA256)" ipxe/wimboot "$(make_var WIMBOOT_VERSION)"
kolla_release "Syft (the SBOM)" anchore/syft "$(make_var SYFT_VERSION)"
kolla_commit socd clbi/ProxmoxSoc "$(make_var SOCD_VERSION)"
kolla_commit "The web application firewall" clbi/SelfImprovingWAF "$(make_var WAF_VERSION)"
kolla_commit "The CCCP server" clbi/CCCP-Server "$(make_var CCCP_SERVER_VERSION)"
kolla_commit "The CCCP audit" clbi/ComplianceCheckerCrossPlatform-CCCP "$(make_var CCCP_TOOL_VERSION)"
kolla_commit "unattended-installer (also run make unattended-installer)" clbi/unattended-installer "$(make_var UNATTENDED_INSTALLER_VERSION)"
kolla_release "golangci-lint (ci.yml)" golangci/golangci-lint "$(sed -n 's/^ *version: *\(v[0-9.]*\)$/\1/p' .github/workflows/ci.yml | head -n1)"
kolla_release "rest-server (ci.yml)" restic/rest-server "$(sed -n 's/.*rest-server@\(v[0-9.]*\).*/\1/p' .github/workflows/ci.yml | head -n1)"

# Container images with version tag X.Y in image/avbilder.txt: is there a newer
# X.Y? Patch versions come along by themselves when the image is rebuilt.
grep -v '^[[:space:]]*#' image/avbilder.txt | while read -r ref; do
    case "$ref" in *:[0-9]*.[0-9]*) ;; *) continue ;; esac
    tagg=${ref##*:}
    case "$tagg" in *[!0-9.]*) continue ;; esac
    namn=${ref%:*}
    s=$(skopeo list-tags "docker://$namn" 2>/dev/null | jq -r '.Tags[]' | grep -E '^[0-9]+\.[0-9]+$' | sort -V | tail -n1)
    if [ -z "$s" ]; then
        echo "| $namn | \`$tagg\` | \`?\` | could not read the tags |"
    elif [ "$s" != "$tagg" ] && [ "$(printf '%s\n%s\n' "$tagg" "$s" | sort -V | tail -n1)" = "$s" ]; then
        echo "| $namn (image/avbilder.txt) | \`$tagg\` | \`$s\` | |"
    fi
done > /tmp/kolla-avbilder.$$
avbilder=$(cat /tmp/kolla-avbilder.$$)
rm -f /tmp/kolla-avbilder.$$

if [ -n "$rader$avbilder" ]; then
    echo "| Component | Pinned | Latest | Link |"
    echo "|---|---|---|---|"
    printf '%s' "$rader"
    [ -n "$avbilder" ] && echo "$avbilder"
fi
exit 0
