#!/bin/sh
# Tries the image's hardening (ADR 0016) against CCCP's profile baseline in an
# Ubuntu 24.04 container: the same packages, the files in mkosi.extra and the script
# harda. Checks of the kernel (sysctl), running services and the firewall
# cannot be tried in a container and are tried with `make image-test`.
#
#   sudo image/harda-test.sh /path/to/ComplianceCheckerCrossPlatform-CCCP
set -eu
cccp=${1:?give the path to CCCP}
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
print(f'{sum(r["Status"] == "Pass" for r in d["Results"])} passed, {len(fail)} failed:')
for r in fail:
    print(f'  {r["Id"]}  {r["Title"]}')
PY
