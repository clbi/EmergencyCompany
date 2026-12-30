# EmergencyCompany

A bootable USB stick that rebuilds the critical IT of a company hit by ransomware from a blank slate, in one sweep, while a technician follows the progress and answers questions in a graphical interface.

## Glossary

Everything is in English from now on (Claes, 2026-12-21). Everything shown to people (the GUI, the installer, logs, alerts and documentation) uses the English terms, and new code identifiers, packages and file names use them too. Older code uses the Swedish terms, so each entry gives the Swedish term in brackets. Identifiers that are stored or exchanged (question IDs, step IDs, JSON and YAML fields, vault paths, existing file names) keep their Swedish names so that saved answers and environment repos keep working; don't rename them. The exception is our own services: their containers, steps, places in `company.yaml`, DNS names and log sources are English (ADR 0053), and the old names are translated in `internal/oldnames`.

**Conductor** (_dirigent_)
The machine that has been booted from the USB stick and installed in the conductor role. Runs the web GUI and orchestrates the whole build. Runs no company services itself, but can share its machine with a host (see Role).
_Avoid_: master, controller, server.

**Host** (_värd_)
A machine installed from the same USB stick in the host role. Runs service containers and VMs on behalf of the conductor. An installation can have several hosts.
_Avoid_: node, worker, hypervisor.

**Role** (_roll_)
The choice made when installing from the USB stick: conductor, host, or conductor and host on the same machine (role file value `dirigent-och-vard`, ADR 0023). In the last case the conductor pairs with the host by itself.

**Host agent** (_värdagent_)
The program on a host that receives and carries out tasks from the conductor.

**Service** (_tjänst_)
A company function deployed on a host, for example DNS, DHCP, LDAP, firewall, identity service or the chat. Our own services are small Go containers.

**Placement** (_plats_)
Which host a service runs on, set under `hosts[].services` in the company description. A service without a placement runs on the router. Moving a service moves its data through the backup and keeps its address (ADR 0024).

**Plan** (_plan_)
The ordered set of steps that the conductor runs to build the company's environment, with dependencies between the steps.

**Step** (_steg_)
A single action in the plan, for example "deploy DNS on host 1". A step has a state (waiting, running, done, failed, waiting for answer) and reports progress.

**Question** (_fråga_)
When a step needs information from the technician it pauses and asks a question in the GUI, for example the company's domain name or IP network.

**Technician** (_tekniker_)
The person on site at the affected company who boots the USB stick and answers questions.

**Directory** (_katalog_)
The LDAP service with the company's users and groups. Users are added in the GUI, manually or by CSV import.

**Identity service** (_identitetstjänst_)
Our own Keycloak-like service that gives all applications a shared sign-in with passkeys, via OIDC and SAML where needed. The users come from the directory. In text for technicians and staff it is called **the sign-in service**, since that is what they use it for.

**Windows join** (_Windows-anslutning_)
The choice of how Windows machines are joined to a domain: Entra ID (via M365) or Samba AD.

**socd**
A separate project (Claes) that receives logs and handles monitoring. All services send their logs there.

**Web application firewall** (_WAF_)
Claes' SelfImprovingWAF at `waf.<domain>`, in front of the web services and the own apps. It stops requests that look like attacks and is controlled from socd (ADR 0035).
_Avoid_: firewall alone (that is the router's), proxy.

**CCCP**
Claes' auditing tool ComplianceCheckerCrossPlatform (WinCompliance). Every machine audits itself every day and sends the report and an SBOM to the **CCCP server** at `cccp.<domain>`, which shows compliance, vulnerabilities and what to patch first.
_Avoid_: compliance agent, scanner.

**Windows media** (_Windows-media_)
The unpacked Windows ISO on a host, used by both Windows VMs and network installs. The host downloads it from Microsoft, or the technician says where the ISO is; it is not on the USB stick.

**Ubuntu media** (_Ubuntu-media_)
The unpacked Ubuntu Desktop ISO on a host, used by network installs (ADR 0048). The host downloads it from ubuntu.com. The users sign in to the computers with their account in the directory (ADR 0049).

**Answer file** (_svarsfil_)
`autounattend.xml`, which the conductor writes for each Windows installation so that it runs without questions. The same file is on a USB stick made with clbi/unattended-installer from the settings on the Computers page (ADR 0030). For Ubuntu it is an autoinstall file (`user-data`).

**Release**
A version of the USB image on GitHub's releases page, for example `v2026.12.21`, built every night when the code has changed and otherwise every week. Has a signed **version file** (`manifest.json`). The installer installs the latest release if it is newer than the USB stick and the machine has internet (ADR 0019).
_Avoid_: build, artifact.

**Client management** (_klienthantering_)
Our own service that keeps the company's Windows, Mac and Linux computers up to date and gives them policies, programs, the company CA, Wi-Fi and shares.
_Avoid_: MDM, Intune, SCCM.

**Client agent** (_klientagent_)
The program `ec-klient` that runs as a service on each client (Windows service, launchd on Mac, systemd on Linux) and checks in with client management.

**Computer tunnel** (_datorns tunnel_)
The VPN tunnel (WireGuard) that the client agent keeps up on every computer, from boot and outside the office, without the user doing anything (ADR 0018). Users' own devices are added on the VPN page instead.
_Avoid_: always-on VPN, device tunnel.

**Install script** (_installationsskript_)
`install.sh` from client management, which connects a Mac or Linux computer: it installs the company CA and the client agent. The conductor shows the command with the script's checksum. The Windows equivalent is `setup.ps1`.

**Mac profile** (_Mac-profil_)
`company.mobileconfig` from client management, with the company CA and Wi-Fi. The user approves it in System Settings.
_Avoid_: MDM profile (there is no MDM).

**Phone profile** (_telefonprofil_)
The company CA, the Wi-Fi and a VPN device of its own for one user's phone, emailed with instructions or handed over from the Users page (ADR 0025).
_Avoid_: MDM profile (there is no MDM).

**Intranet** (_intranät_)
The staff's start page at `intranet.<domain>`: a guide to the services and the **contact list**, which shows the people in the directory with role, phone number, email and chat name (ADR 0027).
_Avoid_: portal, dashboard.

**Email server** (_mejlserver_)
The company's own server for email at `mail.<domain>`, chosen in the plan instead of Microsoft 365, with a **webmail** and a mailbox for everyone in the directory and every group (ADR 0032). The webmail is our own (ADR 0046).
_Avoid_: mail relay (that is another company's server, which the email server may send through).

**Hardening** (_härdning_)
The security settings every machine gets when it is deployed: the conductor and hosts via the USB image, the clients via client management. The yardstick is that CCCP's `baseline` profile passes, with known deviations in ADR 0016.
_Avoid_: security baseline, GPO.

**File server** (_filserver_)
The service `fileserver` at `files.<domain>` with one share per group in the directory, a common share and home directories. Users sign in with their username and password from the directory.
_Avoid_: NAS, file server in Samba AD.

**Share** (_utdelning_)
A folder on the file server reached over SMB, for example `\\files.foretaget.se\ekonomi`. The group's members in the directory get access.
_Avoid_: network drive.

**M365 tenant** (_M365-tenant_)
The company's Microsoft 365 environment (optional). Created and licensed by a human; the conductor configures domain, users and Teams via Microsoft Graph with its own app registration. The users come from the directory. The company's domain can be **federated** to the identity service, so that users sign in to M365 with their passkey.
_Avoid_: the Office account, Azure.

**Export package** (_exportpaket_)
What `ec-export` takes out of the company's existing, healthy environment in advance: users, groups and computers from AD and Entra ID, DNS zones, DHCP ranges and suggestions for the conductor's first questions. A zip file, optionally encrypted with a passphrase (`.ecx`), kept offline and loaded by the conductor.
_Avoid_: backup (the package contains no secrets and no data from the file server).

**Collector** (_insamlare_)
`ec-export` when it is set up to make a package every day on a computer in the company. It seals the packages with a public key, so it cannot open them itself (ADR 0029).

**Receiver** (_mottagare_)
The service `intake` on the router, which takes in packages from collectors in other networks. One way: packages can be handed in from the internet but only be read by the conductor. On from the start (ADR 0029).
_Avoid_: data diode (it is one-way in software, not physically).

**Crisis documents** (_krisdokument_)
Documents that are good to have when everything else is down, for example the crisis plan and the insurance policy. Collected with the guide in `ec-export`, kept in the export package and on the conductor, and published on the intranet if the company wants (ADR 0028).

**Backup**
Encrypted daily copies of everything in the company's environment that cannot be rebuilt from the USB stick: the conductor's state and the services' `/data`. Taken with restic.
_Avoid_: backup (about the export package), snapshot.

**Own app** (_egen app_)
A container image of the company's own choice that the conductor deploys, listed under `apps` in the company description and on the Apps page (ADR 0026). The services are what the product brings with it; an own app is what the company adds.
_Avoid_: service, plugin.

**Internet test** (_internettest_)
The checks on the conductor's Internet page: the host tests its way out from the WAN card and outwards, and says what to try at the first thing that fails (ADR 0031).
_Avoid_: speed test, ping.

**Network map** (_nätverksdiagram_)
The diagram on the conductor's Network page: the internet, the router, the hosts and their services, with the address of each part and whether the conductor reaches it right now (ADR 0034).
_Avoid_: topology, monitoring.

**Network settings** (_nätverksinställningar_)
What a machine has on the company network: LAN card, address, gateway and DNS server. Changed on the Network page or in the network menu, together with the plan's IP network and WAN card. A change is on trial until it is confirmed, otherwise the old settings come back (ADR 0036).
_Avoid_: network configuration, IP settings.

**Network menu** (_nätverksmenyn_)
The menu on a machine's own screen (Alt+F2) that changes its network settings when the conductor's web page cannot be reached: the program `ec-network` (ADR 0036).
_Avoid_: console, recovery mode.

**Backup disk** (_backupdisk_)
A USB disk labelled `EC-BACKUP-<n>` with an encrypted repository. At least two take turns: one sits in the backup host, the other is kept off site.

**Backup store** (_backuplager_)
The service on the backup host that receives the backups to the disk that is plugged in, `backup.<domain>`. It only accepts new backups and cannot be asked to delete anything; only it prunes old ones.
_Avoid_: backup server, NAS.

**Cloud copy** (_molnkopia_)
A copy of the backups in an S3 bucket with Object Lock, which nobody can delete until the lock period has expired. Optional.

**Recovery key** (_återställningsnyckel_)
The 24-word password that encrypts the backups. Shown once during the build and printed. Without it no backup can be read.

**Restore** (_återställning_)
Reading back a backup: a folder on the file server, a service's data, or the whole company when the conductor is installed from the USB stick.

**Maintenance window** (_underhållsfönster_)
The time, Sundays at 05:00 unless another is chosen on the Updates page (ADR 0051), when the conductor restarts what needs restarting after updates: one machine or service at a time, the router host last among the hosts and the conductor very last (ADR 0021). Security updates are installed every night at 04:00.
_Avoid_: service window, patch window.

**Update** (_uppdatering_)
A new version of our programs, the kernel or a service's image, installed in the maintenance window, after an approval on the conductor's Updates page, or at once with Update now (ADR 0033). Not the machines' security updates, which are always installed.

**Company description** (_företagsbeskrivning_)
The file `company.yaml` that describes the whole desired environment: the company, the network, the hosts, the services, users and groups, shares, VPN devices, M365 and backup. No secrets, only their names in the vault (ADR 0022). Version 1 of the format was called `foretaget.yaml` and had Swedish keys; the conductor still reads it and writes it back as `company.yaml` (version 2).
_Avoid_: config file, manifest (the manifest is the release's version file).

**Environment repo** (_miljörepot_)
The Git repo with the company description. Lives on the conductor, which is also its Git server. What is on `main` applies.
_Avoid_: infra repo, config repo.

**Git server** (_Git-servern_)
The conductor's own git over HTTPS at `git.<domain>:8443`, for fetching the environment repo and pushing branches with an access key.
_Avoid_: GitHub, Forgejo.

**Change proposal** (_ändringsförslag_)
A branch in the environment repo that an administrator discusses and merges on the Environment page. The conductor says what it would change.
_Avoid_: pull request, merge request.

**Access key** (_åtkomstnyckel_)
A person's password for git on one computer. It can push proposals but not merge them.

**Reconciliation** (_avstämning_)
When the conductor compares a new company description with the previous one and reruns the steps affected.
_Avoid_: deploy, sync.

**Deviation** (_avvikelse_)
A difference between the company description and how things really are, for example a firewall rule added directly on a host. Raises an alert in socd. An administrator chooses Fix (_Rätta_, the step is rerun) or Take into repo (_Ta in i repot_, the current state is written into the file).
_Avoid_: drift (it means something else in Swedish).
