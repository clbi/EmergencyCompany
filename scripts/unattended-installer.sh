#!/bin/sh
# Copies the parts of clbi/unattended-installer that the Windows deployment uses
# (ADR 0030) from the pinned version into internal/unattended.
#
#   scripts/unattended-installer.sh <commit>
set -eu
cd "$(dirname "$0")/.."
ref=$1
base=https://raw.githubusercontent.com/clbi/unattended-installer/$ref
for f in windows/autounattend.template.xml catalog/windows-apps.json windows/payload/Install-Apps.ps1; do
    # GitHub now and then answers 503 to the CI's machines for a while.
    curl -sSfL --retry 6 --retry-max-time 180 -o "internal/unattended/$(basename "$f")" "$base/$f"
done
