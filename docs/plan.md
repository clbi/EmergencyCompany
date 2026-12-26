# Plan

Each phase ends with something that can be demonstrated from start to finish. The concepts are in [CONTEXT.md](../CONTEXT.md) and the decisions in [docs/adr/](adr/).

## Phase 1: Foundation

A bootable USB image where you choose the role (conductor or host) at installation. The host agent runs containers and VMs on behalf of the conductor. The conductor has a plan engine with steps, dependencies and questions, and a web GUI that shows progress and asks questions. All components log from the start in a format that socd can receive.

**Demo:** boot the conductor and host in QEMU from the same image, pair them and let the conductor deploy a test container on the host while the GUI shows progress and asks a question.

## Phase 2: Network and directory

Our own Go services for firewall and router, DNS, DHCP and NTP. LDAP directory with user administration in the GUI and CSV import.

**Demo:** a client in the new network gets an address via DHCP, resolves names via DNS, reaches the internet through the firewall and can authenticate against LDAP.

**Done.** The first host becomes the router (see [ADR 0006](adr/0006-varden-ar-router.md)). The demo is run with `sudo python3 scripts/demo-fas2.py`.

## Phase 3: Identity and security

Internal PKI (certificate authority), identity service with passkeys (OIDC and SAML), RADIUS for Wi-Fi, secrets vault, VPN based on WireGuard, the chat, deployment of socd with sign-in via the identity service, and the CCCP server that receives audit reports from all machines ([ADR 0017](adr/0017-cccp.md)).

**Demo:** a user registers a passkey, signs in to the chat with it, connects to Wi-Fi with their account and connects via VPN.

## Phase 4: Clients and collaboration

Deployment of Windows machines (VMs and physical via network boot) with Windows join to Entra ID or Samba AD, our own client management for updates and policies (also for Mac and Linux), file server, and M365 as an option (the tenant is created manually, the rest is configured via the Graph API).

The decisions for Windows are in [ADR 0008](adr/0008-windows-klienter.md) and for M365 in [ADR 0010](adr/0010-m365-som-tillval.md) and [ADR 0011](adr/0011-m365-inloggning-med-passkey.md) (sign-in with passkey). The file server is described in [ADR 0013](adr/0013-filserver.md), and the Mac and Linux computers in [ADR 0015](adr/0015-mac-och-linux-klienter.md).

**Demo:** a Windows machine is installed automatically, joined according to the choice, gets its updates and reaches the file server with the user's sign-in.

## Phase 5: Backup

Backup that an attacker cannot delete ([ADR 0014](adr/0014-backup.md)): USB disks that take turns and a backup store that only accepts new backups, an optional locked copy in S3, daily backups of everything that cannot be rebuilt, alerts in socd, and restore of a file, a service or the whole company from the USB stick.

1. Backup store: `ec-svc backuplager` (rest-server, append-only) on the backup host with the repository on the USB disk that is plugged in, with certificate, firewall and DNS.
2. The host agent backs up its workloads with restic on behalf of the conductor, with pause, `pg_dump` and `samba-tool`.
3. The conductor schedules, creates the recovery key and backs up its own state.
4. Pruning and a weekly restore test on the backup store.
5. Cloud copy to S3 with Object Lock (optional).
6. Alerts in socd and the Backup page in the GUI, with disk swaps and new disks.
7. Restore of files and single services from the GUI.
8. Restore the whole company from backup when installing the conductor.

**Demo:** the company runs with backup, an "attacker" on a host encrypts the file server and tries to delete the backups, socd raises an alert, the deletion is refused, and a new conductor from the USB stick restores the whole company to the time before the attack.

## Phase 6: The environment as code

The whole desired environment is described in `company.yaml` in the environment repo, which lives on the conductor ([ADR 0022](adr/0022-miljon-som-kod.md), [ADR 0045](adr/0045-the-conductor-is-the-git-server.md)). Changes in the GUI become commits, and others can make changes with proposals that the conductor tries out. When `main` changes, the conductor reconciles and reruns the steps affected. Deviations raise alerts in socd, and an administrator fixes them with one click. The company's own containers are listed in the same file ([ADR 0026](adr/0026-own-apps.md)).

1. (#149) The company description: schema, `company.yaml` is written from the conductor's state and every change in the GUI becomes a commit in a local repo.
2. (#150) Reconciliation: the conductor reads the file, the steps declare what they read and changes in the file rerun the steps affected.
3. (#151) The Git server at `git.<domain>`, with a protected `main`. First Forgejo, since ADR 0045 the conductor itself.
4. (#152) Review of change proposals: whether the file is valid and what will be rerun.
5. (#153) Deviations: checks per step, the Deviations page with Fix and Take into repo, and alerts in socd.
6. (#154) Rebuild from `company.yaml` at installation, with a case in the test of the whole restore.

**Demo:** a colleague adds a user and a DNS record in a change proposal, the conductor shows what will be rerun, and after the merge both exist. Someone then adds a firewall rule directly on the router host. socd raises an alert, and the rule is removed with Fix.

## Hardening

All machines that are deployed are hardened according to [ADR 0016](adr/0016-hardning.md) and measured with CCCP's `baseline` profile: the conductor and hosts already in the USB image, Windows, Mac and Linux clients with a hardening script from client management.

## Email

A company without Microsoft 365 can choose its own email server with a webmail in the plan ([ADR 0032](adr/0032-local-email.md), [ADR 0046](adr/0046-our-own-webmail.md)). It is ready when the plan is done; the Email page shows the DNS records that are left to add.

## Outside the plan for now

- Print service
