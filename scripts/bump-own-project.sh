#!/bin/sh
# Moves one of our own projects, which are pinned in the Makefile, to its latest
# commit and makes a commit of it (ADR 0033). Changes nothing if it is already
# the latest. Needs gh (signed in) and jq.
#
#   scripts/bump-own-project.sh socd|waf|cccp-server|cccp-audit|unattended-installer
set -eu
cd "$(dirname "$0")/.."

case "$1" in
    socd) repo=clbi/ProxmoxSoc var=SOCD_VERSION name=socd ;;
    waf) repo=clbi/SelfImprovingWAF var=WAF_VERSION name="the web application firewall" ;;
    cccp-server) repo=clbi/CCCP-Server var=CCCP_SERVER_VERSION name="the CCCP server" ;;
    cccp-audit) repo=clbi/ComplianceCheckerCrossPlatform-CCCP var=CCCP_TOOL_VERSION name="the CCCP audit" ;;
    unattended-installer) repo=clbi/unattended-installer var=UNATTENDED_INSTALLER_VERSION name=unattended-installer ;;
    *) echo "unknown project $1" >&2; exit 2 ;;
esac

old=$(sed -n "s/^$var ?= *//p" Makefile)
new=$(gh api "repos/$repo/commits/HEAD" --jq .sha)
echo "$old$new" | grep -qxE '[0-9a-f]{80}' || { echo "unexpected versions: $old, $new" >&2; exit 1; }
if [ "$old" = "$new" ]; then
    echo "$name is current."
    exit 0
fi
# Only forward: a history that has been rewritten needs a look.
compare=$(gh api "repos/$repo/compare/$old...$new" --jq '{status, total: .total_commits, subjects: [.commits[].commit.message | split("\n")[0]]}')
status=$(echo "$compare" | jq -r .status)
if [ "$status" != ahead ]; then
    echo "$repo: $new is $status compared with $old, not ahead" >&2
    exit 1
fi
# The subject shows on the conductors' Updates page. Issue numbers and names in
# it belong to the other repo, so they must not become links or close issues here.
clean='gsub(" *\\(#[0-9]+\\)"; "") | gsub("[#@]"; "")'
subject=$(echo "$compare" | jq -r ".total as \$n | .subjects | map(select(startswith(\"Merge \") | not)) | (.[-1] // \"new version\") | $clean | .[:120] + (if \$n > 1 then \" (\(\$n) commits)\" else \"\" end)")
body=$(echo "$compare" | jq -r ".subjects[-30:][] | $clean | \"- \" + .[:200]")

sed -i "s/^$var ?= .*/$var ?= $new/" Makefile
if [ "$1" = unattended-installer ]; then
    make unattended-installer
fi
git add Makefile internal/unattended
git commit -q -m "Update $name: $subject" -m "$body"
git log -1 --stat
