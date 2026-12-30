# 21. Updates of the deployed environment

Status: decided. Claes: "Sen så behöver vi ju hålla allt uppdaterat när det är igång och kör både server side och på klienterna." ("Then we of course need to keep everything updated once it's up and running, both server side and on the clients.") The details below are assumptions made by Claude.

When new versions are installed can be chosen since [ADR 0033](0033-choosing-when-to-update.md): in the maintenance window as below, only after an approval, or at once. When to look for them is set on the same page ([ADR 0039](0039-when-to-look-for-updates.md)), and so is when the maintenance window is ([ADR 0051](0051-when-to-restart.md)).

## Context

Once the company has been built it must be kept up to date without anyone having to come back with a new USB stick. What needs updating is:

| What | Where | How it gets there today |
| --- | --- | --- |
| The Ubuntu packages | Conductor and hosts | The USB image; no apt ([ADR 0016](0016-hardning.md) says "new image") |
| The kernel and initrd (a UKI on the ESP) | Conductor and hosts | The USB image (issue #146: now also the release) |
| Our programs: `dirigent`, `vardagent`, `ec-svc`, `ec-klient` | Conductor, hosts, the services, the clients | The USB image |
| Off-the-shelf container images (Postgres, Samba and others) | Hosts | The USB stick ([avbilder.txt](../../image/avbilder.txt)) or the registry |
| The operating system | Clients | Windows Update, macOS and apt/dnf via client management ([ADR 0008](0008-windows-klienter.md), [ADR 0015](0015-mac-och-linux-klienter.md)) |
| The client agent and socd agent | Clients | Installed once and never updated |
| Programs handed out by client management | Clients | Installed once and never updated |

The repo gets signed releases with the USB stick's contents (`internal/release`, the workflow `release.yml`): a manifest signed with ed25519 and artifacts with SHA-256, among them `ec-program-linux-amd64.tar.zst` with all our programs. The USB stick updates itself from the same channel when it has internet. This ADR concerns the environment that is already running.

The nights are busy: the backup runs at 01:00 (can be changed on the Backup page) and the backup store prunes and tests the repository on Sundays at 03:00 ([ADR 0014](0014-backup.md)).

## Decision

### Times

- **Security updates** are installed every night at 04:00 (with up to 30 minutes of random delay) on the conductor and hosts. The services keep running.
- **The maintenance window** is Sundays at 05:00. Then the conductor restarts what needs restarting, one machine or service at a time. Nothing is restarted while a backup is running.
- The clients follow client management's time (default 03:00), as before.

### The Ubuntu packages on the conductor and hosts

- The image gets `apt` and `unattended-upgrades`, with Ubuntu's archive in `/etc/apt/sources.list.d/ubuntu.sources`. `unattended-upgrades` installs only from `noble-security`, every night. That gives the same security fixes (OpenSSL, glibc, Podman, libvirt and more) that Ubuntu gives everyone else, without waiting for a new release.
- The kernel packages (`linux-*`) are held (`apt-mark hold`) and are on `unattended-upgrades`' blacklist. The kernel boots from a UKI on the ESP built with our own initrd, so a kernel from apt wouldn't boot. The kernel is updated with the release instead (below).
- The kiosk's Chromium comes from the XtraDeb PPA (Ubuntu's Chromium is a snap) and the PPA is only used while the image is built, so Chromium is also updated with the release. The kiosk only shows the conductor's own GUI and the company's services.
- If a package restarts itself (for example `podman` or `libvirt`) it does so right away, as in ordinary Ubuntu. If a package requires a reboot (`/run/reboot-required`) the machine is rebooted in the maintenance window.
- CCCP's checks WC-LNX-UPD-002 and WC-LNX-UPD-003 thereby pass on the conductor and hosts; the deviation in ADR 0016 is removed.

### Our programs and the kernel, from the release

- The conductor looks for a new release a quarter of an hour after start and then every night at 04:15 (`programuppdatering.Download`), if the build has a public release key. A release whose signature doesn't match is not used, and this is logged. A newer release is downloaded to `/var/lib/emergencycompany/dirigent/program` with the version file and signature; the Computers page shows that it is waiting for the maintenance window.
- In the maintenance window the conductor sends the programs to one host at a time (`PUT /v1/program`, the router host last). The host checks the signature and that the version is newer itself; it doesn't trust the conductor. It unpacks the programs and puts them in place with `/usr/lib/emergencycompany/installera-program`, the same script that puts them in the image, and restarts the host agent. Each file is written next to the old one and renamed, so running services keep their old file until they are restarted.
- The conductor waits until the host agent answers with the new version. Then the host's services have a newer `ec-svc` than they started with, and they are restarted one at a time (see the container images below). Last, the conductor installs the programs on itself and restarts.
- The previous version of `dirigent` and `vardagent` is saved as `.forra`. If the new one doesn't start (five attempts in two minutes), `ec-forra@.service` restores the previous one. A host that doesn't answer with the new version stops the maintenance, so that no more hosts and not the conductor are updated, and the conductor logs `uppdatering misslyckades` (update failed).
- The containers must keep running while the host agent restarts. Podman keeps a container's supervisor (conmon) in the service that started it when systemd has set `INVOCATION_ID`, so systemd stopped every container with the host agent, waited 90 seconds, counted the restart as failed and had the previous version restored. The host agent therefore removes `INVOCATION_ID` for itself, and each supervisor gets a scope of its own. When it starts it also starts containers that have stopped (`podman start --all`), as `podman-restart.service` does at boot. Containers started by v2026.12.29 or older are in the agent's service until the machine has been rebooted.
- If the host agent has been away and answers with another version than the new one, the previous version has been restored, and the conductor stops at once instead of waiting for 18 minutes.
- Client management hands out `ec-klient` from the services' root directory, so the clients get the new agent when the programs have been installed on the host (below).
- **The kernel** (issue #146) comes with the release as `ec-kernel-linux-amd64.tar.zst`, signed in the same version file as the programs. `scripts/karnartefakt.sh` packs it from the built image: the UKI from the ESP (the kernel, our initrd and the command line), the modules from `/usr/lib/modules/<version>` and the file `karnversion`. The conductor downloads it together with the programs at 04:15. Up to v2026.12.28 the file was called `ec-karna-linux-amd64.tar.zst`. Host agents of those versions refuse the programs when the version file lists that name ("the kernel in … is missing"), because the programs and the kernel are sent in separate calls. The new name lets them be updated the ordinary way; they get their kernel with the release after that. The old name must not be used again.
- In the maintenance window each host gets the kernel after the programs (`PUT /v1/karna`), if it runs another kernel and hasn't already received it. The host checks the signature itself and that the release is not older than its programs, so that an old signed kernel can't be sent there. `/usr/lib/emergencycompany/installera-karna` puts the modules in place and the UKI on the ESP as `<prefix>-<version>+3.efi`, with the same prefix as the running UKI so that systemd-boot chooses the newest version. The script writes `/run/reboot-required` as apt does, so the conductor reboots the host right afterwards (and waits out a running backup, as with other reboots). The conductor gets its kernel last, before its own reboot.
- **Boot counting**: systemd-boot tries the new kernel three times (`+3`). The command line has `panic=10 rd.emergency=reboot`, so a kernel that doesn't boot reboots the machine instead of stopping in an emergency shell. After three attempts systemd-boot goes back to the previous kernel. `ec-start-klar.service` succeeds when the machine's agent has run for half a minute without restarting; only then is `boot-complete.target` reached and `systemd-bless-boot` removes the counter from the name.
- If the host reboots with a kernel other than the new one, the conductor stops the maintenance and logs `uppdatering misslyckades` with `arbetslast=kärna` (workload=kernel), as when the programs don't start. A kernel that didn't boot (`+0` in the name) is not installed again; the conductor alerts about it once a day until a newer release arrives.
- The kernel from the USB stick is never removed, and of the kernels from releases only the running one and the new one are kept (the ESP is 512 MB).
- The kernel is only changed in the maintenance window and only when there is a newer release, like the programs. A kernel that hangs without panicking (no reboot) is not restarted by itself; then someone has to reboot the machine, and systemd-boot has already counted down the attempt.

### The container images

- The images have a tag that follows a version with patches (for example `postgres:16-alpine`). The host agent pulls the same tag again once a day if the host has internet (`podman pull`). If the image has changed, the service is restarted in the maintenance window.
- New major versions (for example Postgres 17) come only with a new release, since they may require migration and are tried in the repo first.

### The clients

- **The client agent updates itself.** The instructions get the field `agent` with version, address and SHA-256 for the computer's platform. If the agent has a different version it downloads the new one, checks the SHA-256, replaces itself and restarts. On Windows the running file is replaced by renaming (`ec-klient.exe` → `ec-klient.exe.forra`), which Windows allows.
- **The socd agent** is reinstalled when its SHA-256 in the instructions changes. The agent remembers which one it installed.
- **Handed-out programs** that are to be kept up to date (`Package.Upgrade`) are reinstalled when the file's SHA-256 changes, that is when client management gets a new version from the release or the administrator uploads one.
- **Microsoft's other programs** (Office, .NET and more) are updated with Windows Update (`AllowMUUpdateService`). Apps from the Microsoft Store are updated automatically.
- **The Linux clients** install all updates from the distribution's archive and from third-party archives the computer has added (`Unattended-Upgrade::Origins-Pattern` with all origins), and Flatpak apps are updated every night if Flatpak exists. On Mac, App Store apps were already updated automatically.
- The agent reports whether the computer is waiting for a reboot. Clients are not rebooted by client management; Windows Update and macOS handle that themselves outside working hours.

### What is visible

- The Computers page shows, for the conductor and each host, when security updates were last installed, whether a reboot is pending, which kernel is running (and whether a new kernel didn't boot) and which version of our programs is running, and for each client the agent's version and whether the computer is waiting for a reboot. A version older than the latest is shown as *gammal* (old).
- The conductor logs `uppdatering misslyckades`, `omstart misslyckades` and `ingen säkerhetsuppdatering` (update failed, reboot failed, no security update, when a machine hasn't been updated for three days), and socd alerts on them (`internal/services/socd/rules/uppdateringar.yml`).

## Consequences

- The conductor and hosts change after installation. What they run is no longer exactly what is on the USB stick, but it is still signed releases and Ubuntu's signed packages. If you want a known state you reinstall from a new USB stick, as before.
- Without internet nothing is updated, and the Computers page shows it. The image works as before.
- On Sundays at 05:00 the services may be gone for a few minutes. The router host is restarted last among the hosts, and the conductor very last.
- A release that doesn't start on a host is stopped by the rollback to `.forra`, and the rest of the hosts are not updated until the error is fixed; the conductor logs it.
- The kernel change can't be tested fully in CI. The Go part and `installera-karna` are tested with unit tests; the boot itself with boot counting must be tested in QEMU.
