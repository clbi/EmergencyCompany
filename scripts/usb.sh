#!/bin/sh
# Skapar EmergencyCompanys USB-minne på Linux eller macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.sh | sh
#
# Hämtar ec-usb från den senaste releasen och kör det med sudo. ec-usb visar
# USB-minnena, hämtar den signerade imagen, kontrollerar den och skriver den.
set -eu

REPO=${EC_REPO:-clbi/EmergencyCompany}

case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) echo "Operativsystemet $(uname -s) stöds inte. Använd Linux, macOS eller Windows." >&2; exit 1 ;;
esac
case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "Processorn $(uname -m) stöds inte." >&2; exit 1 ;;
esac

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT INT TERM
echo "Hämtar ec-usb för $os/$arch …"
curl -fsSL -o "$dir/ec-usb" "https://github.com/$REPO/releases/latest/download/ec-usb-$os-$arch"
chmod +x "$dir/ec-usb"

# Skriptet läses från en pipe, så frågorna ställs på terminalen.
if [ "$(id -u)" -eq 0 ]; then
	"$dir/ec-usb" "$@" </dev/tty
else
	echo "ec-usb behöver sudo för att skriva till USB-minnet."
	sudo "$dir/ec-usb" "$@" </dev/tty
fi
