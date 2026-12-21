#!/bin/sh
# Provar härdningen av imagen (ADR 0016) mot CCCP:s profil baseline i en
# Ubuntu 24.04-container: samma paket, filerna i mkosi.extra och skriptet
# harda. Kontroller av kärnan (sysctl), tjänster som körs och brandväggen
# kan inte provas i en container och provas med `make image-test`.
#
#   sudo image/harda-test.sh /sökväg/till/ComplianceCheckerCrossPlatform-CCCP
set -eu
cccp=${1:?ange sökvägen till CCCP}
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
docker run --rm -v "$here:/src:ro" -v "$cccp:/cccp:ro" -v "$out:/out" ubuntu:24.04 sh -c '
	set -e
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -qq >/dev/null
	apt-get install -y -qq --no-install-recommends systemd systemd-timesyncd apparmor auditd sudo libpam-pwquality nftables podman kmod gawk unattended-upgrades >/dev/null
	cp -r /src/mkosi.extra/etc/. /etc/
	cp -r /src/mkosi.extra/usr/share/. /usr/share/
	sh /src/mkosi.extra/usr/lib/emergencycompany/harda
	cd /cccp && sh unix/wincompliance.sh scan --profile baseline --format json --output /out >/dev/null || true'
python3 - "$out" <<'PY'
import glob, json, sys
d = json.load(open(glob.glob(sys.argv[1] + "/*.json")[0]))
fail = [r for r in d["Results"] if r["Status"] in ("Fail", "Error")]
print(f'{sum(r["Status"] == "Pass" for r in d["Results"])} godkända, {len(fail)} underkända:')
for r in fail:
    print(f'  {r["Id"]}  {r["Title"]}')
PY
