# 20. The chat program on all computers

Status: decided (Claes asked whether the Mattermost client is deployed on all clients; the details are Claude's assumptions). The program can be removed again, see [ADR 0042](0042-removing-programs.md)

## Context

The Mattermost server is set up in phase 3 at `https://chatt.<domain>` with sign-in via the identity service and passkey ([ADR 0007](0007-fas3-tjanster-pa-routern.md)). The computers, however, got no chat program: users had to find the web address themselves or download Mattermost Desktop and enter the server. After a ransomware attack the internet may be off or unreliable, and the chat is often the first thing everyone needs.

## Decision

- **Mattermost Desktop comes along on the USB stick**, pinned to a version and checksums in the `Makefile` (`MATTERMOST_DESKTOP_VERSION`, `make chattprogram`). The files are fetched from the project's GitHub releases when the image is built and put in the services' root directory: the MSI under `/windows`, the Mac and Linux files under `/klienter`. Nothing is fetched from the internet at the company.
- **Client management hands out the program to all computers** with the agent, the same way as WireGuard in [ADR 0018](0018-vpn-alltid-uppe.md):
  - Windows (x64): `mattermost-windows-amd64.msi`, installed for all users in `C:\Program Files\Mattermost`.
  - Mac (Apple Silicon and Intel): the universal `.dmg`. The agent mounts it and copies `Mattermost.app` to `/Applications`.
  - Linux (amd64 and arm64): `.deb` with apt or `.rpm` with dnf. The agent says which the computer can install.
- **The program is preconfigured with the company chat.** The server is named after the company. Sign-in happens on the server, with passkey via the identity service, just as in the browser.
  - Windows: registry values under `HKLM\SOFTWARE\Policies\Mattermost` (Mattermost's own GPO keys): `DefaultServerList` and `EnableAutoUpdater=0`.
  - Mac: managed preferences in `/Library/Managed Preferences/Mattermost.Desktop.plist` with the same keys, which the program reads with CFPreferences.
  - Linux has no policies. The sign-in helper (`ec-klient anvandare`) adds the server to the user's `~/.config/Mattermost/config.json` and keeps the user's own servers and settings.
  - Users can still add their own servers.
- **The program is kept up to date by client management, not by itself.** The program's own updater is turned off, since it requires internet and would install versions nobody has checked. The package has `upgrade` set: the agent remembers the checksum of the file it last installed (`paket.json` in the agent's directory) and reinstalls when client management hands out a new file. A new version reaches the computers when the USB stick or the deployed environment is updated (ADR 0019), and the version is bumped in the `Makefile` together with the checksums.
- Packages that already existed when the agent first saw them are assumed to be that version and are not reinstalled until the next version.
- Older agents on Mac don't get the `.dmg`, since they would try to run it as a program. The agent says that it can handle it (`packageUpgrade`).

## Consequences

- The USB stick grows by about 760 MB (six installation files).
- Windows on ARM gets no chat program; the client agent exists only for x64.
- Passkeys in the program go through Electron (Chromium). On Windows, Windows Hello and security keys are used as in Edge. On Mac and Linux security keys work, but passkeys in the iCloud keychain or Touch ID have not been tried in the program. If they don't work the user signs in in the browser at `https://chatt.<domain>` instead.
- Not tried on real hardware: the installation on Mac (`hdiutil`/`ditto`) and that the program reads the managed preferences. The logic is tested with fake commands.
