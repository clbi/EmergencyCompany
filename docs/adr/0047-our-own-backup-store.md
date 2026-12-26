# 47. Our own server for restic's protocol

Status: decided (Claes chose to replace rest-server, 2026-12-26; the details are Claude's assumptions). Replaces rest-server in [ADR 0014](0014-backup.md).

## Context

The backup store received the backups with rest-server as a library. We used a small part of it, additions to one repository, and had our own check of client certificates in front. It brought 14 of the 57 Go modules in `ec-svc`, among them all of Prometheus's client. The backup store is also what stands between an attacker and the backups, so it should be easy to read all of it.

## Decision

- **`internal/services/backupstore/repo.go` speaks restic's REST protocol** for the one repository on the disk: create, list, read, add. Any other address is not found.
- **restic stays.** It encrypts, deduplicates, prunes and restores. The format on the disk is the same, and restic can use the disk without our server, which the pruning and the restore from a disk do.
- **Nothing can be changed or deleted, except locks.** restic removes its own locks after each run. There is no setting that allows more.
- **The contents must match the name.** A file is named after the SHA-256 of its contents, and one that does not match is refused.
- **A file gets its name when all of it is on the disk.** Until then it is in `tmp` in the repository. This now goes for the repository's `config` too; rest-server wrote it in place, so a broken connection could leave half a file that could not be replaced. What is left in `tmp` after a power cut is removed before the weekly pruning.
- **Only version 2 of the protocol's list** (names with sizes) is answered, which is the one restic asks for.

## Alternatives

- **Keep rest-server.** It works and is maintained, but most of it is for other uses than ours: passwords, several users, quotas and metrics.
- **Our own backup program too.** A mistake in the encryption or the format could make backups unreadable, and it would be noticed when they are needed. restic is used and examined by many.

## Consequences

- We have to follow restic if the protocol changes. CI runs the pinned restic against the backup store: backup, check of all data, restore, and an attempt to delete.
- As before, a host that an attacker controls can fill the disk and remove locks, but not touch the backups that are there.
