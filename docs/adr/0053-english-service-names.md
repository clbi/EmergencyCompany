# 53. English names for our own services

Status: decided (Claes asked for English names on all services, "like brandvagg and filserver"; the names and the details are Claude's assumptions)

## Context

The services' own names were still Swedish: in the DNS, on the Computers page, in socd and in `company.yaml`. They were kept so that saved answers and environment repos would keep working. An installed environment has them in its data directories, its backups, the conductor's state and the computers' settings.

## Decision

| Before | Container, `ec-svc` and log source (`ec-…`) | Plan step and `company.yaml` | DNS name |
| --- | --- | --- | --- |
| `brandvagg` | `firewall` | `router` (as before) | – |
| `filserver`, `filer` | `fileserver` | `fileserver` | `files` |
| `valv` | `vault` | `vault` | `vault` |
| `klient`, `klienthantering` | `clientmgmt` | `clientmgmt` | `clients` |
| `backuplager` | `backupstore` | `backupstore` | `backup` (as before) |
| `chatt` | `chat` (as before) | `chat` | `chat` |

- The conductor's own firewall unit is `ec-firewall.service`. `ec-brandvagg.service` is an alias in the image, since an installer on an older USB stick turns on that name when it installs a newer release.
- An installed environment changes by itself when it is updated. The conductor sees the old step IDs in its saved plan and runs again the steps that deploy a renamed service or have the names in their configuration. No questions are asked again.
- The host moves the data: when it gets a workload under its new name it removes the old container and renames its directory. If the new directory already has data, nothing is moved or deleted.
- `company.yaml` with the old names is read as if it had the new ones, and is written with them at the next change.
- Backups from before have the old names in their tags. They are still found and can be restored.
- `klient.<domain>` and `filer.<domain>` stay in the DNS and in the certificates, since computers check in with the one and users have mapped drives to the other. `chatt.<domain>` and `valv.<domain>` are gone: signing in there would end up at the new address anyway.
- The old names are reserved, like the new ones, so that no own app gets them.
- All translations are in `internal/oldnames`.

Not changed: the programs `dirigent`, `vardagent` and `ec-klient` with their system services. The script that installs an update is the one already on the machine, and its units start the programs by those names, so a release without them would leave the machine without its agent. Names that are only seen inside the state (`valv.nyckel` among the conductor's secrets, `valv.enc`, `backuplager.json`) are not changed either.

## Consequences

- The services are gone for some minutes after the update, one at a time, while the steps run.
- Bookmarks to the chat and the vault have to be changed. People who had turned on notifications in the chat have to do it again at the new address.
- An own app called `chat`, `vault`, `clients` or `files` must get another name; the file is not valid until then.
- The first backup of a renamed service reads all of its files again, but restic only stores what is new. What is a normal number of changed files is learned again.
- `image/e2e/upgrade.py` installs an older release in QEMU, updates it to the branch's programs and checks the services and their data (the workflow *Update from a release*).
