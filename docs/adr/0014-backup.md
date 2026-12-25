# 14. Backup that an attacker cannot delete

Status: decided. Claes: backup once a day, to USB disks and optionally to S3. The details below are assumptions made by Claude.

## Context

EmergencyCompany rebuilds a company after ransomware. The new environment must not end up in the same situation again: an attacker who gets in starts by deleting or encrypting the backups, and only then encrypts the rest. The backup must therefore withstand an attacker having full control of a host, the conductor or an administrator account.

What can be rebuilt from the USB stick (the programs, the configuration the conductor writes) needs no backup. What cannot be rebuilt is data and identities:

| What | Where | How often | Note |
| --- | --- | --- | --- |
| The conductor's state | `/var/lib/emergencycompany/dirigent` (plan, answers, `hemligheter.json`, the company CA certificate) | every night and after every plan change | Without it nothing else can be restored automatically |
| PKI | `pki` `/data` | every night | The CA key. Protected by the repository's encryption (see *Keys*) |
| The directory | `ldap` `/data` | every night | Users, groups, NT hashes |
| The identity service | `idp` `/data` | every night | Passkeys and signing keys. Without it everyone must re-register their passkeys |
| The vault | `valv` `/data` | every night | Already encrypted by the vault |
| VPN | `vpn` `/data` | every night | The server's key and the devices' public keys |
| Mattermost | Postgres via `pg_dump`, the files in `mattermost` `/data` | every night | The dump is taken instead of the database files so that it is always consistent |
| The file server | `filserver` `/data` | every night | Most data. Changes most during an attack |
| Samba AD | `sambaad` `/data` via `samba-tool domain backup offline` | every night | Computer accounts and GPOs. The users come from the directory anyway |
| Client management | `klient` `/data` | every night | The clients' keys and policies |
| socd | `socd` `/data` | every night | The logs are needed to investigate an attack afterwards |
| The Git server | `git` `/data` | every night | The environment repo with `company.yaml` and its history (ADR 0022) |
| The CCCP server | Postgres via `pg_dump` | every night | The audit history of all computers (ADR 0017). Not `cccp` `/data`: it only has the vulnerability database, over 1 GB that is downloaded again, and the server was paused while it was read |

DHCP leases and Windows media (`windeploy`, `/var/lib/emergencycompany/media`) are not included; they are recreated.

## Decision

### Tools

- The backup is made with **restic** and received by **rest-server**. Both are open-source Go programs that come along on the USB stick, like Mattermost and Samba (ADR 0005). restic encrypts everything at the sender and deduplicates, so the daily backups only take up what has changed.

### Where the backup lives

1. **Backup disks.** The company has at least two USB disks that take turns. One sits in the **backup host**, the other is kept off site. A disk that isn't plugged into any machine can't be reached by any attacker, and that is what makes the backup safe. The backup host is the router host, where all services run (ADR 0006); the disk is plugged into it. The host mounts a file system labelled `EC-BACKUP-<n>` at `/run/emergencycompany/backupdisk` (udev rule and `ec-backupdisk@.service` in the image), and the mount is propagated into the backup store's container. A new disk is prepared in the GUI: the conductor asks before it formats, gives the disk the label `EC-BACKUP-<n>` and creates a restic repository on it. Each disk is a repository of its own with the same recovery key.
2. **The backup store** is `ec-svc backuplager` on the backup host: rest-server in `--append-only` mode with the repository on the disk that is plugged in. The hosts can add new backups but never change or delete old ones. It has its own address (`backup.<domain>`, next in line after `filer`) and only accepts HTTPS with client certificates from the company CA, and only from the conductor and the hosts (the same names as their certificates for socd). Attempts to delete are logged as `nekad radering av backup` (denied deletion of backup). `GET /v1/status` shows which disk is plugged in. A disk counts as prepared when `ec-backupdisk.json` (label and date) exists in its root. If no prepared disk is plugged in it answers 503, and the backup is logged as failed. Swaps are logged as `backupdisk isatt` (backup disk inserted) and `backupdisk urtagen` (backup disk removed).
3. **Swapping disks.** The GUI reminds once a week to swap disks. The technician or someone at the company unplugs the disk, takes it home and plugs in the other one. The backup store recognises the disk by its label and carries on. The first backup on a disk that has been away takes a little longer, since everything that changed since then is included.
4. **Cloud copy (optional).** An S3 bucket with **Object Lock in compliance mode** and 30 days of locking. The backup store copies there every night after the backup with `restic copy`. Not even whoever holds the bucket's keys can delete locked objects before the time has expired. The technician gives the bucket's address and keys as a question; the bucket is created by a human, since Object Lock can only be turned on when the bucket is created.

### Who can delete

- Only the backup store itself prunes old backups (`restic forget --prune`, one group per host and workload), on Sundays at 03:00, on the disk that is plugged in. It gets the password as `restic-password` from the conductor. No other machine can ask for a prune.
- Keep: 14 daily, 8 weekly and 12 monthly. The cloud copy is kept for 90 days.
- An attacker who takes over the backup host can destroy the disk that is plugged in, but not the one at home or the cloud copy.

### Keys

- The repositories' password is created by the conductor and shown **once** as a **recovery key** (24 words from a list of 256 Swedish words without å, ä and ö, i.e. 192 bits; the step *Backup: återställningsnyckel* waits until the technician has confirmed that it is printed) which the technician prints and hands to the company's management, together with the export package's passphrase. It is also in the vault under `tjanster/backup-recovery-key`, which only `admins` can see (it was shared with all staff under `delat/` until 2026-12-21), but the vault is in the backup, so the printed key is the one that counts.
- The PKI's CA key goes into the backup like the other data, protected by restic's encryption with the recovery key. An attacker who can read the backup disk but doesn't have the key can't read the CA key and so can't issue certificates. (An earlier version of this ADR said the CA key would be encrypted once more with the recovery key; with the same key that adds no protection, so it was dropped, 2026-12-21.)

### How a backup is taken

- The conductor schedules, at 01:00 every night (can be changed on the Backup page, but not to 02:00–03:59 when the backup host prunes and tests the repository), and also backs up its own state after every plan change. It asks each host (`POST /v1/backup` in the host agent's API) to back up its workloads according to the table. The host agent runs restic against the backup store with the host's own client certificate. A backup can also be started directly from the GUI.
- To keep the data consistent the container is paused (`podman pause`) while the directory is read, a few seconds for the small services. Postgres and Samba AD use their own tools instead and are not paused. The file server is not paused; it is read as it is.
- Each backup is tagged with host, workload and the conductor's plan version, so that a restore knows which configuration the data belongs to.

### Monitoring

- Each backup is logged to socd (`backup klar`, `backup misslyckades`; backup done, backup failed; number of changed files and bytes). New base rules alert when:
  - a workload hasn't had a successful backup for 26 hours,
  - the same backup disk has been plugged in for more than 14 days (no disk is off site),
  - a backup of the file server has an unusually large number of changed files compared with the last week (encryption in full swing),
  - the backup store gets a request to delete or overwrite (it is always refused, but it means someone is trying).
- socd can only alert on single log lines, not on something *missing* or compare with last week. So the conductor keeps the state (`internal/backupstatus`), works out late backups, a disk plugged in for too long and unusually many changed files, and logs it (`ingen lyckad backup`, `samma backupdisk har suttit i länge`, `ovanligt många ändrade filer i backup`; no successful backup, the same backup disk has been plugged in for a long time, unusually many changed files in backup). The base rules in `rules/backup.yml` turn those lines, and the host agent's and backup store's own, into alerts.
- The GUI gets a **Backup** page with the latest successful backup per workload, which disk is plugged in and when it was swapped, the size and the cloud copy's status. New disks are also prepared there.

### Restore

- **Test every week:** the backup store runs, on the disk that is plugged in, `restic check --read-data-subset=5%` and restores the directory's latest backup to a temporary directory and checks that it can be read. The result is logged and shown in the GUI.
- **Single files:** the GUI can restore a folder on the file server from a chosen point in time to a new folder (`restored-<date>`) in the same share, so that nothing is overwritten.
- **A whole service:** the GUI can restore a workload's `/data` from a chosen point in time. The workload is stopped, the data is replaced and it is started again.
- **The whole company:** the plan's first question is *Börja från blankt papper* (Start from a blank slate) or *Återställ från backup* (Restore from backup). When restoring, the technician plugs the latest backup disk into the conductor, enters the recovery key and chooses which night's backup to read back (the latest is preselected; if the attacker has been inside for a while you choose one from before the first alert in socd). The conductor reads back its state (secrets, the company CA, the directory's settings, M365, its own CA and the answers to the plan's questions, but not the old hosts or the network card choices), writes `aterstallning.json` and restarts. Then the plan runs as usual: the hosts are paired and each workload with `Data: true` gets its `/data` restored from the same night's backup before it starts (Postgres is loaded with `psql` once the database is running). Meanwhile the conductor serves the backup disk to the hosts on port 7445, with its own CA and a short-lived client certificate per host. Samba AD is read back with `samba-tool domain backup restore` when the container starts (the backup is put in `/data/aterstall`). Samba refuses to reuse the domain controller's name, so `dc1` becomes `dc2`; the computers find it anyway via the domain's DNS. A computer that has changed its machine password after the backup must be rejoined. The sync from the directory starts over, so users added after the backup are included. If no backup disk is left, the technician chooses *Molnkopian i S3-hinken* (The cloud copy in the S3 bucket), temporarily connects the conductor to a network with internet and gives the bucket and a key that may read it. The conductor copies the chosen night's backups (`restic copy`) to `molnkopia/` in its state, asks the technician to connect it back to the new network and then serves the copy to the hosts just like a backup disk; the hosts don't reach the internet until the firewall is up. The conductor needs room for one night's data. The copy is removed when all services are restored, or at the latest when the first nightly backup starts.
- **Single folders and services** are restored from the Backup page (`POST /v1/restore` in the host agent's API). A folder ends up in `restored-<date>` next to the original; a whole service is stopped, its data is set aside as `data.fore-aterstallning-<date>` and replaced. For Samba AD only the domain is set aside (`samba.fore-aterstallning-<date>`); the shares are not touched.

## Consequences

- The company loses at most one day's data. Anyone who wants more frequent backups of the file server can change the schedule; nothing in the solution prevents it.
- Security depends on the disks actually being swapped. That is why the GUI reminds and socd alerts when the same disk has been plugged in for too long. Without swapping and without a cloud copy, the backup protects against mistakes but not against an attacker.
- The disks need to hold about three times the amount of data.
- The cloud bucket costs money and requires an account with a provider that has S3 Object Lock. The technician chooses the provider; nothing in the code is tied to one.
- The recovery key is a single point where everything can be lost. Without it no backup can be read. That is the price for an attacker with a disk not being able to read it.
- `podman pause` gives a few seconds' pause in the directory and the identity service every night.
- restic handles Object Lock through the bucket's default lock applying to new objects; lock files that can't be deleted give warnings the copy must tolerate. This is tested in the integration test against MinIO with Object Lock.
- The clients' own files (the Windows computers' desktops) are not included. Users are to save on the file server or in M365. M365 data is not backed up by EmergencyCompany.
