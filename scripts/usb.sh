#!/bin/sh
# Creates the EmergencyCompany USB stick on Linux or macOS:
#
#   curl -fsSL https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.sh | sh
#
# Downloads ec-usb from the latest release and runs it with sudo. ec-usb shows
# the USB sticks, downloads the signed image, checks it and writes it.
set -eu

REPO=${EC_REPO:-clbi/EmergencyCompany}

case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) echo "The operating system $(uname -s) is not supported. Use Linux, macOS or Windows." >&2; exit 1 ;;
esac
case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) echo "The processor $(uname -m) is not supported." >&2; exit 1 ;;
esac

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT INT TERM
echo "Downloading ec-usb for $os/$arch …"
curl -fsSL -o "$dir/ec-usb" "https://github.com/$REPO/releases/latest/download/ec-usb-$os-$arch"
chmod +x "$dir/ec-usb"

# The script is read from a pipe, so the questions are asked on the terminal.
if [ "$(id -u)" -eq 0 ]; then
	"$dir/ec-usb" "$@" </dev/tty
else
	echo "ec-usb needs sudo to write to the USB stick."
	sudo "$dir/ec-usb" "$@" </dev/tty
fi
