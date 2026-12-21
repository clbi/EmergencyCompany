# EmergencyCompany

**The whole company's IT back in one day, from a USB stick.**

## Management summary

When ransomware strikes, the company stops. Servers are encrypted, sign-in doesn't work, backups have often been deleted and nobody knows which machines can be trusted. Restoring the old environment takes weeks, and there is a real risk that the attacker comes back with it.

EmergencyCompany turns this around. Instead of repairing the old environment, we build a **new, clean and hardened company network from a blank slate**, on site and on the same day:

- **One technician, one USB stick, two computers.** The technician boots two machines from the USB stick. One becomes the conductor with a graphical interface, the other becomes the host and runs all services.
- **The interface asks the questions, the rest happens by itself.** Company name, domain, IP network, whether Microsoft 365 should be used. Then the conductor builds the network, directory, sign-in, chat, file server, backup and computers, and shows the progress step by step.
- **Nobody inherits the attacker's foothold.** Everything is installed fresh, with its own certificates and hardening from the first boot. Users and groups can be carried over from the old environment with an export package taken out in advance.
- **Passwords are replaced by passkeys.** One shared sign-in with passkeys for all services, including Microsoft 365, makes phishing and stolen passwords useless.
- **The next attack won't be a disaster.** Backups are taken every night to a store that only accepts new backups and cannot be deleted, with an optional locked copy in the cloud. Everything logs to a SOC that raises alerts, and the whole company can be restored from the USB stick and the backup disk with 24 words.
- **Nothing to license for the base environment.** Network, directory, sign-in, VPN, vault and monitoring are small services of our own, written in Go. Microsoft 365 and Windows are options.

The result is a company that is back up and running with email, chat, files, Wi-Fi, VPN and working computers, in an environment that is more secure than the one that fell.

## How it works

![From USB stick to a working company in five steps](docs/bilder/installation-i-korthet.svg)

Every step in the plan has dependencies, so several services are built at the same time as soon as what they need is ready. The detailed picture with every question and every step is in the [installation flow](docs/handbok/installationsflode.svg), and how it is done in practice is described in the [technician's handbook](docs/handbok/README.md).

## The network that is built

![Network map: internet, the host with all services, switch, conductor and computers](docs/bilder/natverk-oversikt.svg)

The host becomes the company's router and firewall and runs all services as containers and virtual machines. The conductor controls the hosts over encrypted, mutually authenticated connections. All addresses and ports are in the [detailed network map](docs/handbok/natverkskarta.svg), and how the computers are installed and connected is in the [client flow](docs/handbok/klientflode.svg).

## What the technician sees

<table>
<tr>
<td width="50%"><img src="docs/bilder/gui-plan.png" alt="The plan in the GUI with all steps done"></td>
<td width="50%"><img src="docs/bilder/gui-backup.png" alt="The backup page raising an alert about an unusually large number of changed files"></td>
</tr>
<tr>
<td>The plan shows every step and its state, and asks questions when it needs answers.</td>
<td>The backup page shows each night's backup and raises an alert when a server suddenly changes an unusually large number of files, as when something is being encrypted.</td>
</tr>
</table>

The screenshots were taken before the conductor's GUI was translated to English, so they show Swedish labels.

## What's included

| Area | Contents |
|---|---|
| Network | Firewall and router, DNS, DHCP, NTP, Wi-Fi with RADIUS, WireGuard VPN that is always up outside the office |
| Identity | User directory (LDAP), sign-in with passkeys and SSO, internal PKI, secrets vault, Samba AD for Windows |
| Collaboration | Mattermost chat, file server with one share per group, Microsoft 365 as an option |
| Computers | Windows via network install or as a VM, Mac and Linux, our own client management with updates |
| Security | Hardening according to CCCP's baseline, logs and alerts in socd, compliance auditing of all machines |
| Backup | Nightly backup to a store that cannot be deleted, rotating backup disks, locked cloud copy, restore of everything from the USB stick |
| Operations | Signed releases, security updates in a maintenance window |

The concepts are explained in [CONTEXT.md](CONTEXT.md), the plan is in [docs/plan.md](docs/plan.md) and the decisions behind it in [docs/adr/](docs/adr/).

## Development

Requires Go 1.24 and golangci-lint.

```sh
make test    # tests with the race detector
make lint    # go vet and golangci-lint
make build   # static binaries in bin/
```

The whole restore from the USB stick is tested every night in QEMU (see [image/e2e](image/e2e)).

### Structure

- `cmd/dirigent`: the conductor's web GUI and plan engine
- `cmd/vardagent`: the agent on each host
- `cmd/ec-svc`: our own services (DNS, DHCP, directory, sign-in, vault and more)
- `cmd/ec-install`: the installer on the USB stick
- `cmd/ec-klient`: the agent on the Windows, Mac and Linux computers
- `cmd/ec-export`: takes users, groups, DNS and DHCP out of the company's existing environment in advance (see [docs/export.md](docs/export.md))
- `cmd/ec-release`: signed releases
- `cmd/ec-usb`: writes the latest release to a USB stick from Linux, macOS or Windows (started by the one-liners in [scripts/usb.sh](scripts/usb.sh) and [scripts/usb.ps1](scripts/usb.ps1))
- `image/`: the USB image
- `internal/`: shared packages
- `docs/adr/`: architecture decisions
