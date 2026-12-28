# 8. Windows clients: installation, join and client management

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

## Context

Phase 4 is to install Windows machines automatically, both as VMs on a host and as physical computers via network boot, join them to Entra ID or Samba AD according to [ADR 0003](0003-windows-anslutning.md), and keep them up to date with our own client management. Windows cannot be on the USB stick for licensing reasons, and Windows Setup only reads the installation media's UDF file system.

## Decision

### Installation media

- The plan first asks whether the host should download Windows 11 from Microsoft itself (added December 2026):
  - ordinary Windows 11 in English (English International, en-GB), as Claes chose: the host gets a link from Microsoft's download page with the same calls as the page and the Fido script (vlscppe, ov-df, software-download-connector). The flow is undocumented and can stop working when Microsoft changes it; it is only tested against a fake server.
  - Windows 11 Enterprise Evaluation (English, en-GB): the link is read from the Evaluation Center, with a known fwlink as fallback. The answer file picks image 1 and leaves out the product key. It stops working after 90 days and is an emergency solution.
- If the download fails, or the technician chooses to provide the ISO, the plan asks for a Windows 11 ISO: an https link (for example the time-limited link from Microsoft's download page) or a path on the host (for example a second USB stick).
- The host agent fetches the ISO and unpacks it with `7z` (which reads UDF) to `/var/lib/emergencycompany/media/<name>`. The unpacked directory is used by both VMs and network boot.
- The product key is an optional answer. Without a key, Microsoft's generic installation key for Pro is used, and the machine is activated later.

### The same answer file everywhere

The conductor writes an `autounattend.xml` per installation. It skips all questions in Setup and OOBE, sets the computer name (`PC-<sequence number>`), language and time zone, gives the built-in administrator a random password (saved in the vault) and in the `specialize` pass runs `setup.ps1` from client management (over HTTP, checked against a SHA-256 in the answer file). The script contains the company CA, installs it and fetches the agent and its SHA-256 over HTTPS. The answer file is shared with clbi/unattended-installer, which can also put it on a USB stick ([ADR 0030](0030-unattended-installer.md)).

### VMs

libvirt with UEFI, Secure Boot and an emulated TPM (`swtpm`) so that Windows 11 accepts the machine. The disk is SATA and the network card e1000e, so no extra drivers are needed. The installation ISO and a small ISO with the answer file (created with `xorriso` on the host) are attached as CD drives.

### Physical computers via network boot

A service of our own, `windeploy`, on the router host with its own address (`deploy`, .16) following the pattern in [ADR 0007](0007-fas3-tjanster-pa-routern.md):

- DHCP points PXE clients there. UEFI gets `snponly.efi`, BIOS `undionly.kpxe` (from Ubuntu's ipxe package) via TFTP, and iPXE then fetches a script over HTTP.
- iPXE boots Windows PE from the installation media's `boot.wim` with `wimboot` and injects a `winpeshl.ini` and a start script. The script connects to a read-only SMB share with the installation files and runs `setup.exe` with the answer file.
- The SMB share is served by `smbd` in the same container as the service, with its own account whose password is in the start script. The share contains only Microsoft's installation files.
- iPXE is not signed by Microsoft, so Secure Boot must be turned off on physical computers during the installation. The GUI says so.

Ubuntu is installed the same way since December 2026 ([ADR 0048](0048-ubuntu-over-the-network.md)).

### Samba AD

- Runs as a container on the router host with its own address (`ad`, .17). The image `ghcr.io/clbi/emergencycompany/samba` (Ubuntu 24.04 with Samba) is built in CI. The service code is `ec-svc sambaad`, which is mounted in from the host's root directory for services, so the image only needs replacing when Samba is updated.
- The domain is `ad.<the company's domain>`, since Microsoft advises against AD owning the same name as the web. The company DNS forwards that zone to Samba's own DNS.
- The directory is the source of truth. `sambaad` syncs users and groups from there once a minute. Passwords are synced as NT hashes: the directory stores an NT hash next to the argon2id hash when the password is set, and hands it out only to the Samba service over mutual TLS. Users therefore can't change their password in Windows; that is done in the directory.
- A dedicated join account (`ec-join`) may join computers. Its password is in the vault and in the answer file.
- Samba AD is also a file server with a common share and home directories.

### Entra ID

Entra join requires an account in the tenant and cannot be prepared offline. The answer file then doesn't skip OOBE's account page, so the user signs in with their work account and the machine is joined to Entra ID. The client agent is still installed in `specialize`. Autopilot and provisioning packages are investigated together with the M365 part.

### Client management

- A service of our own, `klient` (`https://klient.<domain>`, address .18), and a Windows service of our own, `ec-klient`, written in Go.
- The agent registers with an installation token from the answer file and gets a client certificate from the client service's own CA. After that it checks in every five minutes over mutual TLS.
- The response contains policies (registry values under `HKLM`), Windows Update settings (as policy registry values) and program packages (MSI or EXE with SHA-256, installation arguments and a registry key showing that the package exists). The agent reports machine info, installed packages and results.
- The conductor configures policies and packages and shows the clients in the GUI.

### Logging

The Windows clients log to socd with the socd agent, which client management installs as a package when socd exists ([#47](https://github.com/clbi/EmergencyCompany/issues/47)).

## Consequences

- The router host needs the addresses .16–.18 free (socd got .15, see ADR 0009), which holds since DHCP hands out .100–.249.
- The USB image gets the packages `ovmf`, `swtpm`, `xorriso`, `7zip` and `ipxe`, plus `wimboot` from the iPXE project.
- The NT hash is as weak as in Active Directory. It is never handed out by the directory's ordinary API.
- Kerberos keys for AES are not created from an NT hash, so Samba hands out RC4 tickets until the user changes their password in the directory after Samba AD has started. Then the directory also sends the password in plain text to the Samba service once, so that AES keys are created.
- The whole Windows flow cannot run in CI. The services are tested with unit tests and Samba AD in a container; the Windows installation itself is tested on real hardware or a host with KVM.
