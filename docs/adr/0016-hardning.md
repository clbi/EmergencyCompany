# 16. Hardening of all machines that are deployed

Status: decided. Claes: all machines that are deployed are to be hardened, and clients and servers are to run CCCP (ComplianceCheckerCrossPlatform) reporting to CCCP Server. The details below are assumptions made by Claude.

## Context

EmergencyCompany rebuilds a company after ransomware. The new environment must not be as easy to get into as the old one. Claes' own tool [CCCP](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP) checks the hardening of Windows, Linux and macOS against ISO 27002 and CIS, and is to run on all machines (the rollout of CCCP and the socd agent is described in an ADR of its own). The hardening is therefore measured with CCCP: a freshly installed machine must pass CCCP's `baseline` profile, and every deviation must be known and justified here.

The machines are:

| Machine | How it is built | Where the hardening lives |
| --- | --- | --- |
| Conductor and hosts | The USB image (mkosi, Ubuntu 24.04) | `image/` |
| Windows clients | Answer file and client management ([ADR 0008](0008-windows-klienter.md)) | client management, `ec-klient` |
| Mac and Linux clients | `install.sh` and client management ([ADR 0015](0015-mac-och-linux-klienter.md)) | client management, `ec-klient` |

The containers on the hosts (the services) are not scanned by CCCP and are hardened by running with their own root directory and only `ec-svc` ([ADR 0005](0005-inbyggda-tjanster-utan-registry.md)).

## Decision

### Yardstick: CCCP's baseline profile

- The hardening follows the checks in CCCP's `checks/linux`, `checks/os` (Windows) and `checks/macos` at the `baseline` level, with the profile's parameters (passwords at least 14 characters, history 24, lockout after 5 attempts for 15 minutes, screen lock after 15 minutes and more).
- When CCCP gets new checks, the hardening is updated, not the other way round. Deviations that are intentional are in the table below.

### Conductor and hosts

Everything lives in the image, so that the machine is hardened already when it starts for the first time:

- `image/mkosi.extra/etc/` contains the files: `sysctl.d/60-ec-harda.conf` (ASLR, ptrace, link protection, no ICMP redirects, source routing or core dumps, logging of martian packets), `modprobe.d/60-ec-harda.conf` (cramfs, freevxfs, hfs, hfsplus, jffs2, dccp, rds, sctp and tipc can't be loaded), `audit/rules.d/60-ec-harda.rules` (the CIS rules for accounts, sudo, sign-ins, time, network, permissions, denied access, mounts, deletion, modules and commands as another user, only for signed-in users so that the services don't fill the log), `security/` (pwquality, faillock, pwhistory, no core dumps), `sudoers.d/60-ec-harda`, persistent journal, NTP fallback, `profile.d` (idle shells are logged out after 15 minutes), Podman requires fully qualified image names, and a sign-in banner that doesn't reveal the operating system.
- `/usr/lib/emergencycompany/harda` runs when the image is built and changes the packages' own files: `login.defs`, `useradd`, `pam_wheel` for `su`, the PAM profiles for password quality, history and lockout (`pam-auth-update`), permissions on account files, `auditd.conf` and services that aren't needed.
- The image gets the packages `auditd`, `sudo`, `libpam-pwquality` and `nftables`, and `apt` with `unattended-upgrades` for the security updates ([ADR 0021](0021-uppdateringar-i-drift.md)). dpkg's database is kept (`CleanPackageMetadata=auto`) so that CCCP and SBOMs see which packages exist.
- AppArmor (the `apparmor` package) loads Ubuntu's profiles at boot. Podman then gives each container the profile `containers-default` and libvirt gives each VM its own profile, as on an ordinary Ubuntu server. The package also turns on `kernel.apparmor_restrict_unprivileged_userns`, so only programs with a profile that allows `userns` may create their own user namespaces. The kiosk's MiniBrowser needs that for WebKit's sandbox and therefore gets the profile `/etc/apparmor.d/ec-kiosk`, like Ubuntu's profile for epiphany. Should a service be stopped by AppArmor it shows as `apparmor="DENIED"` in the journal and in socd.
- The installer mounts `/dev/shm` with `nosuid,nodev,noexec`.
- The conductor gets its own firewall (`ec-brandvagg.service`, `brandvagg-dirigent.nft`): everything inbound is denied except the GUI (TCP 8080), the hosts' pairing announcements (UDP 7445), DHCP responses and ICMP. The conductor connects to the hosts and socd itself, so the responses are let in as established traffic.
- The hosts get their own firewall managed by the host agent (`internal/hostfw`, the table `inet ec_vard`), since the ports depend on which services the plan puts on the host. Everything inbound is denied except the host agent's API (TCP 7443), responses, ICMP, DHCP responses, traffic from the containers' own networks (`podman*`) and the ports each workload with `HostNetwork` states in `Workload.Inbound`. The ports are opened before the service starts and closed when it is removed, and saved in `brandvagg.json` so that they are loaded again when the host restarts. The firewall is loaded only after pairing. Traffic that is routed or bridged (internet for the clients, VMs on `br0`, published container ports) goes through forward and is not affected; the boundary towards the internet is handled by the router's firewall service in its own tables. A workload with `HostNetwork` that lacks `Inbound` leaves the firewall open, so that a new service doesn't silently stop working; a test in `cmd/dirigent` makes sure all the conductor's workloads state their ports. Services that were running before the host got the firewall also count as such until the conductor has redeployed them.

### Windows clients

Client management gets a built-in hardening that applies to all Windows clients and that the administrator doesn't need to configure. It is delivered as a PowerShell script in the instructions, with SHA-256, and the client agent runs it as SYSTEM when it changes and once a day, so that local changes are corrected. The script uses SIDs and GUIDs instead of names, since Windows may be in Swedish. It configures:

- The account policy and user rights with `secedit` (passwords, lockout, the guest account, debugging and drivers only for administrators).
- Advanced auditing with `auditpol`, log sizes with `wevtutil`, PowerShell logging and the command line in process events.
- The registry values in baseline: LSA protection, NTLMv2, no LM hashes, WDigest off, SMB signing, SMBv1, LLMNR, UAC, RDP with NLA, WinRM without Basic, AutoRun, SmartScreen, Schannel without SSL and RC4, Point and Print, telemetry and virtualisation-based security (Credential Guard and HVCI).
- The Windows firewall in all profiles with inbound denied, Defender (cloud protection, PUA, network protection, scripts and downloads) and removed features (SMBv1, PowerShell 2.0, Telnet and TFTP).
- Remote registry is turned off, and TLS 1.0 and 1.1 are turned off in Schannel.

The scripts live in `internal/services/klient/harda`. The result (when the script last ran and any error) is reported at check-in and shown in the column *Härdad* (Hardened) on the Computers page.

### Administrator account and BitLocker on Windows

Client management acts as LAPS and as storage for BitLocker keys, since Samba AD can do neither:

- The agent creates the local account `ec-admin` in the Administrators group (SID S-1-5-32-544) with a random 24-character password that is unique per computer and changed every 30 days. The password is handed to client management over mutual TLS before it is set. Once the account exists, the built-in administrator (RID 500) is disabled.
- The agent adds a recovery key on the system disk, hands it to client management and only then turns on BitLocker with TPM (XTS-AES 256, used space only). A computer without TPM is shown as "ingen TPM" (no TPM).
- Client management stores the secrets per computer, keeping the previous password in case the computer didn't get to change it. They are not visible in the list of computers, but are shown with the button *Visa* (Show) on the Computers page, and each viewing is logged to socd. They are included in client management's nightly backup ([ADR 0014](0014-backup.md)).

### Mac and Linux clients

The same mechanism as for Windows, with an `sh` script per platform. On Linux the same settings as for the conductor and hosts (a test in `internal/services/klient/harda` makes sure the kernel settings are the same), plus `ufw` or `firewalld` with inbound denied, screen lock in GNOME, no automatic sign-in and SSH settings if the SSH server exists. The script works on the Debian and Ubuntu family and Fedora/RHEL. On Mac: firewall with stealth mode, Gatekeeper, automatic updates, screen lock, no password hints, a sign-in message, password policy with `pwpolicy` and file sharing and remote management turned off. FileVault is not turned on by the script since it requires the user's password; that is done with the profile ([ADR 0015](0015-mac-och-linux-klienter.md)) and is shown as a deviation until then.

### Known deviations from baseline

| Check | Machine | Why | What applies |
| --- | --- | --- | --- |
| WC-LNX-NET-001 IPv4 forwarding | Hosts | The router host and hosts with containers or VMs must forward traffic | The boundary towards the internet is protected by the firewall service ([ADR 0006](0006-varden-ar-router.md)) |
| WC-LNX-LOG-022 central logging | Conductor, hosts | The logs are sent to socd by the conductor and host agent themselves and by the socd agent ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)), which CCCP doesn't recognise | CCCP should recognise the socd agent; raised with CCCP |
| WC-LNX-MAL-002/003 EDR and file integrity | Conductor, hosts | No EDR is included. The programs' file integrity comes from the image being rebuilt from the USB stick | socd alerts on suspicious behaviour |
| WC-LNX-KRN-012 Secure Boot | Conductor, hosts | The image is not signed | Known limitation in `image/README.md` |
| WC-SYS-013 print spooler | Windows | Users may need to print, and a print service is not in the plan yet | The Point and Print protections are on |
| WC-AUTH-007, WC-MAL-025, WC-PLT-002 VBS | Windows VMs | Requires nested virtualisation on the host | Applies to physical computers |
| WC-AUTH-009 LAPS | Windows | CCCP looks for the Windows LAPS policy. Samba AD doesn't have the LAPS schema, so client management does the same thing itself (see above) | Unique password per computer, changed every 30 days |
| WC-LNX-SSH-018 SSH access per group | Linux clients | Who may sign in with SSH depends on who uses the computer | Set by whoever turns on SSH |
| WC-LNX-SVC-008 CUPS | Linux clients | Users print | Printer sharing and avahi are turned off |

## Consequences

- The hardening is part of the image and client management, not a separate step in the plan. It can't be forgotten and shows in CCCP Server.
- Local accounts on the conductor and hosts are locked for 15 minutes after five wrong attempts. The console is rarely used, but a technician who types the wrong password has to wait.
- An idle shell on the console is logged out after 15 minutes.
- The conductor's GUI is reached only on port 8080. New services on the conductor must be opened in `brandvagg-dirigent.nft`.
- The audit rules increase the amount of logs somewhat. They only apply to signed-in users.
- The hardening can't be fully tested in CI. The Linux part is tested by running CCCP against an Ubuntu 24.04 container with the same files; the kernel and service checks are tested with `make image-test`. The Windows and Mac parts are tested on real machines.
