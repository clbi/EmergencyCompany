# 15. Mac and Linux clients

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

## Context

Companies often have some Mac and Linux computers next to Windows. They must be possible to connect to the new environment as easily as the Windows computers in [ADR 0008](0008-windows-klienter.md): trust the company CA, get on Wi-Fi with RADIUS, reach the file server, sign in to the services with passkey, be kept up to date and send their logs to socd ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)). Mac and Linux are not reinstalled from the USB stick; they already exist, or are installed by the user. (Ubuntu can be installed over the network since December 2026, [ADR 0048](0048-ubuntu-over-the-network.md).)

## Decision

### The same client management and agent

- Client management (`klient.<domain>`) and the client agent `ec-klient` are used for Mac and Linux too. The agent is built for `linux-amd64`, `linux-arm64`, `darwin-amd64` and `darwin-arm64` (`make klienter`) and lives under `/klienter` in the services' root directory, next to the socd agent for the same platforms.
- The agent reports platform and processor at check-in. The response differs per platform: Windows gets registry values as before, Mac and Linux get the company CA, update settings, Wi-Fi, shares, bookmarks, packages for their platform (`.pkg` on Mac, `.deb` or `.rpm` on Linux, with a file showing that the package exists) and the socd agent for their platform.
- On Linux the agent runs as a systemd service, on Mac as a launchd service (`se.emergencycompany.ec-klient`). The program is in `/usr/local/bin/ec-klient`, the state in `/var/lib/ec-klient` or `/var/db/ec-klient` respectively.

### Connecting with one command

- Client management serves `install.sh` over HTTP without sign-in, like `setup.ps1`. The script contains the company CA, the installation token and the agent's SHA-256 for each platform. It installs the CA in the system, fetches the agent over HTTPS with the CA, verifies the checksum and runs `ec-klient install`.
- The conductor's step **Mac och Linux: anslutning** (Mac and Linux: connection) shows the command, which verifies the script's SHA-256 before it runs:
  `curl -fsSo ec.sh http://klient.<domain>/install.sh && echo "<sha256>  ec.sh" | shasum -a 256 -c && sudo sh ec.sh`
- The step asks for the Wi-Fi network's name (SSID) and tells client management about Wi-Fi, the shares and the services (`PUT /v1/miljo` in the conductor's API).

### The company CA and passkey sign-in

- Linux: the CA is added with `update-ca-certificates` (Debian, Ubuntu) or `update-ca-trust` (Fedora, RHEL). Firefox gets a policy (`/etc/firefox/policies/policies.json`) that installs the CA and trusts the system's CAs. Chrome and Chromium on Linux read the user's NSS database, so the sign-in helper (below) adds the CA there with `certutil` if it exists.
- Mac: macOS requires a human to approve new root certificates. `install.sh` is run with sudo in Terminal and adds the CA with `security add-trusted-cert`, and the profile `company.mobileconfig` contains it too. The agent only checks that macOS trusts the CA and otherwise reports an error saying that the profile must be approved.
- Sign-in with passkey happens in the browser against the identity service, as for all other services. On Mac the iCloud keychain or a phone is used; on Linux a phone (via QR code) or a security key, since Linux lacks built-in passkey storage. The sign-in to the computer itself still happens with the computer's local account, except on Ubuntu ([ADR 0049](0049-sign-in-on-ubuntu.md)).
- The browsers on Linux get bookmarks to the sign-in, the chat, the vault and the VPN page in the folder **Företaget** (The company).

### Wi-Fi

- Wi-Fi uses the same EAP-TTLS with PAP as in [ADR 0007](0007-fas3-tjanster-pa-routern.md). The computer only trusts the server name `radius.<domain>` from the company CA.
- Linux: the agent adds the network to NetworkManager (`/etc/NetworkManager/system-connections/`). The password is owned by the user, so NetworkManager asks for the name and password from the directory the first time.
- Mac: Wi-Fi cannot be configured silently without MDM. Client management serves the profile `company.mobileconfig` (CA and Wi-Fi, unsigned), which `install.sh` opens and the user approves in System Settings.

### The file server and VPN

- The shares (`gemensam` and `hem` on `filer.<domain>`) are written to `/etc/ec-klient/miljo.json`. The sign-in helper `ec-klient anvandare` runs as the user at sign-in (autostart in `/etc/xdg/autostart` on Linux, a LaunchAgent on Mac). On Linux the shares become bookmarks in the file manager (GTK), on Mac shortcuts in the folder `~/Filservern`. The sign-in to the file server is saved in the keychain the first time.
- VPN is personal and is created by the user at `vpn.<domain>` with passkey, as before. Mac uses the WireGuard app; Linux imports the file with `nmcli connection import type wireguard`.

### Updates

- Linux with apt: `unattended-upgrades` is installed if needed and turned on, and `apt-daily-upgrade.timer` runs at the hour in the policy. Linux with dnf: `dnf-automatic` with `apply_updates = yes` and the same time. The computer is not restarted automatically.
- Mac: automatic checking, downloading, security updates and (according to the policy) macOS and App Store updates are turned on with `defaults`. macOS chooses the time itself.
- The policy's deferral of updates only applies to Windows.

### Logging

The socd agent is installed as on Windows: the agent asks client management for a client certificate from the company PKI named `klient-<computer name>`, fetches the socd agent for its platform and runs `socd-agent install`. On Linux the systemd journal is sent, on Mac the security-relevant parts of the unified log.

## Consequences

- The installation token is in `install.sh`, which can be fetched from the whole LAN, just as in `setup.ps1`. Whoever can reach the LAN can therefore register a computer. Computers are blocked in client management.
- The Mac profile is not signed and shows as unverified in System Settings. Signing requires a certificate that macOS already trusts.
- Without MDM, Wi-Fi, CA or services on Mac cannot be configured without the user approving it. Apple's MDM (with a push certificate from Apple) is a possible later step.
- The Linux support assumes systemd, and NetworkManager for Wi-Fi. If something is missing the agent reports it as an error in client management instead of stopping.
- Sign-in to the computer itself with the directory's accounts is not included for Mac (Platform SSO) and for other Linux distributions than Ubuntu, which has it since December 2026 ([ADR 0049](0049-sign-in-on-ubuntu.md)).
