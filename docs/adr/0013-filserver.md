# 13. File server with one share per group

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

## Context

Phase 4 is to give the company a file server that the Windows computers reach with the user's sign-in. The Windows join can be Samba AD, Entra ID or none at all ([ADR 0003](0003-windows-anslutning.md)), and Mac and Linux must also be able to use it. [ADR 0008](0008-windows-klienter.md) put a common share and home directories on Samba AD, but that only exists when Samba AD is chosen, and Samba advises against using the domain controller as a file server.

## Decision

- A service of our own, `ec-svc filserver`, runs `smbd` as a **standalone server** (not a domain member) in the Samba image, with `ec-svc` mounted in. It has its own address and the name `filer.<domain>` (the next in line after the services in ADR 0007 and 0009). Only SMB 3 on port 445, no NetBIOS, encryption when the client supports it, and signing required.
- **The directory is the source of truth.** The service fetches users, groups and NT hashes from the directory's `/v1/sync` once a minute with a client certificate (`filserver`) from the conductor's CA. It uses `?losenord=nej` (passwords=no), which neither hands out nor clears the pending plain-text passwords, since Samba AD needs them for AES keys.
- Users and groups are written to the container's `/etc/passwd` and `/etc/group` with the directory's uidNumber and gidNumber, and the NT hashes to Samba's `smbpasswd` file. No passwords can be set or changed on the file server. Disabled users cannot sign in. The latest sync is saved in `/data`, so the file server works after a restart even if the directory doesn't answer.
- **Shares:** one per group in the directory with the same name (`\\filer.<domain>\ekonomi`), only for the group's members; `gemensam` (common) for everyone; and `hem` (home), which shows each user's own directory. The directory on disk is named after the username and the account's number, for example `hem/anna.svensson-10001`, so that a new person who gets the username of someone who has left starts with an empty one ([ADR 0043](0043-accounts-are-told-apart-by-number.md)). The permissions are ordinary Unix permissions: group directories are `2770` with the group as owner and `force group`, so that everyone in the group can change each other's files. Administrators don't automatically get access to all groups; they are added to the group in the directory like everyone else.
- A group that is removed disappears as a share, but the files remain on disk. The same goes for home directories: nobody reaches them over SMB after the account is removed, but the files are still on the host's disk and in the backup. Groups with reserved names (`gemensam`, `hem`, `personal` and the system's own groups) don't become shares.
- **The same sign-in regardless of Windows join.** A standalone Samba server ignores the domain name at NTLM sign-in and only checks the username and NT hash, which are the same as in the directory and in Samba AD. Therefore:
  - AD-joined computers connect with the signed-in user without asking. Kerberos doesn't work (the file server isn't in AD), so Windows falls back to NTLMv2.
  - Entra-joined and standalone computers get a sign-in box the first time. The user enters their username from the directory and password and can save them.
  - Mac and Linux connect to `smb://filer.<domain>/<share>` with the same credentials.
- **Logging to socd:** smbd writes sign-ins as JSON (`auth_json_audit`) and file changes via `full_audit` (connect, new folder, rename, delete). The service turns them into log lines (`inloggning`, `misslyckad inloggning`, `nekad åtkomst till utdelning`, `fil omdöpt`, `fil borttagen`, `mapp skapad`; sign-in, failed sign-in, denied access to share, file renamed, file deleted, folder created) that the host agent sends to socd ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)). Two base rules alert on many failed sign-ins and on an account that renames or deletes hundreds of files in five minutes, which is what ransomware looks like on a file server.
- When the file server exists, the plan runs Samba AD without shares of its own (`fileServer: false`), so that there is only one `gemensam`.

## Consequences

- NTLM must be allowed on the clients. It is the default in Windows 11. If Microsoft turns off NTLM, or if the company wants Kerberos, the file server will have to become a domain member in Samba AD (winbind) when Samba AD is chosen. That is a later change.
- Users who got their password before the directory started storing NT hashes can't sign in to the file server until the password is set again. The service logs which users this applies to.
- Windows shows Unix permissions in the Security tab, and changes there have no effect. Access is controlled only with groups in the directory.
- The size of the home directories is not limited.
- In small networks (/27) the start of the DHCP range is moved up so that the services' addresses are never in it.
- The integration test (`-tags filserverintegration`) runs real smbd and smbclient in the Samba image and tests sign-in with the AD domain name, group permissions, home directories, disabled users, new groups and a changed password without restart.
