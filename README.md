# EmergencyCompany

**A clean, temporary IT environment from a USB stick, so the company can keep working while the ordinary one is rebuilt.**

When ransomware strikes, the company stops. Servers are encrypted, nobody can sign in, and nobody knows which machines can be trusted. In Sophos' [survey for 2026](https://assets.sophos.com/X24WTUEQ/at/jbww7pmb8n3gp99wr6hfq4/sophos-state-ransomware-report-2026.pdf), 55 % of the organisations that were hit had recovered within a week. The rest needed longer.

EmergencyCompany is for that gap. One technician boots one or two computers from a USB stick, answers questions in a graphical interface and gets a new company network: sign-in, chat, file sharing, Wi-Fi, VPN, a password vault, monitoring and backup. Nothing is taken from the encrypted machines.

- [A bridge, not a permanent solution](#a-bridge-not-a-permanent-solution)
- [Who it is for](#who-it-is-for)
- [Why prepare in advance](#why-prepare-in-advance)
- [Before, during and after](#before-during-and-after)
- [How long it takes](#how-long-it-takes): what is measured and what is estimated
- [How it works](#how-it-works) and [what's included](#whats-included)
- [Development](#development)

## A bridge, not a permanent solution

EmergencyCompany is meant to carry the company **until its ordinary IT is running again**. People can sign in, talk to each other and share files, while others investigate the attack and restore the ordinary systems without the whole company waiting for them.

It does **not**:

- decrypt files, clean infected machines or investigate the attack
- bring back line-of-business systems, such as finance, ERP or production systems
- bring back old email or files; that is the job of the ordinary backup
- replace an incident response team, the police report or the insurance company

Email is included if you choose it: Microsoft 365, or an email server of its own with a webmail, which needs a few DNS records. Companies that have their email elsewhere can keep it there.

The environment is hardened from the first boot, installs its own security updates and is backed up every night once a backup disk is plugged in. It is therefore built to run for the weeks a recovery may take. Some small companies may choose to keep it, but that is a decision to make afterwards, in peace and quiet.

## Who it is for

The best fit is a company with **up to about 50 users** (what the [hardware requirements](docs/handbok/01-forberedelser.md#hardware-requirements) are written for), one main office, and work that can go on with email, chat, files and web-based systems. For example:

| Company | Why it helps |
|---|---|
| Accounting, law, consulting, architecture and property firms | The work is mostly communication and documents, and customers and deadlines don't wait |
| Workshops, builders and small manufacturers | The office can handle orders, deliveries and pay while production systems are restored separately |
| Clinics, schools, associations and other small organisations | Many people depend on them, and few have IT staff of their own |
| Suppliers to larger companies and the public sector | Customers increasingly ask for a continuity plan that has been tried |
| IT service providers | One prepared stick and one routine can help many customers, with one export package per customer |

It fits less well if the company has several large sites, can't do anything without a specific server system, or controls industrial processes. A company with everything in the cloud and clean computers may only need parts of it.

### Why now, with AI

AI has not invented a new kind of ransomware attack, but it makes the known ones cheaper and faster:

- **Small companies are worth attacking.** When phishing messages, scripts and reconnaissance can be automated, a small target costs little. Of the ransomware victims whose size is known in Verizon's 2026 report, [96 % were small and medium-sized businesses](https://www.smartindustry.com/industry-news/news/55382133/smbs-manufacturers-are-the-most-vulnerable-to-cyberattacks-verizon-report-finds).
- **Bad spelling no longer gives phishing away.** ENISA describes how attackers use AI to [write tailored messages and scripts and speed up known techniques](https://www.helpnetsecurity.com/2026/09/24/enisa-eu-cyber-threats-report/). Sophos found that [79 % of ransomware attacks started with an identity-based approach](https://www.sophos.com/en-us/blog/sophos-state-of-ransomware-2026). That is why the new environment uses passkeys, which can't be typed into a fake page.
- **There is less time to patch.** According to ENISA the time from when a vulnerability is found until it is used is [approaching zero](https://de.euronews.com/2026/11/10/enisa-warnt-ki-industrialisiert-cyberangriffe-zeit-bis-ausnutzung-sinkt). Prevention is still needed, but so is a plan for the day it fails.

Companies covered by NIS2, in Sweden through the [Cybersecurity Act since 15 January 2026](https://arkiv.regeringen.se/pressmeddelanden/2026/01/nu-skarps-kraven-pa-svensk-cybersakerhet), also have to plan for continuity and crises. A prepared and rehearsed EmergencyCompany can be part of that plan, but doesn't make a company compliant by itself.

## Why prepare in advance

It works without preparation too, but then the first day goes to finding computers, typing in names and looking for the password to the domain registrar. There are three levels, and each one moves work from the crisis to an ordinary weekday:

| Level | What you have ready | What is left when it happens |
|---|---|---|
| **1. The kit** (a few hours) | USB stick, two computers or one, a switch, and an export package with users and groups | Install, answer the questions, onboard |
| **2. Installed computer** | The same, with EmergencyCompany already installed and all questions answered on a separate computer, whose receiver gets a new package every day | Start it if it is off, press *Load and start* on the latest package, onboard |
| **3. Rehearsed** | The same, and a few people have signed in, connected a computer and a phone, and used the chat | The same, but nobody does it for the first time |

**We recommend at least level 1 for everyone, and level 2 if a day's standstill is expensive.** One computer is enough: the role *Conductor and host on the same machine* needs 6 cores, 12 GB memory, 80 GB disk and two network cards (recommended 8 cores, 32 GB and 512 GB SSD).

For level 2, the computer must not be possible to reach from the ordinary network, otherwise it is encrypted along with everything else:

- Give it its own switch and its own way out to the internet. Never join it to the ordinary domain, and don't reuse any passwords.
- Leave it on, or start it at least every other week and leave it on from Saturday evening to Sunday noon. It then installs its updates (Sundays at 05:00, unless you choose another time on the Updates page) and renews its certificates, which are valid for 90 days.
- Let the collector in the ordinary network [send its packages](docs/export.md#automatic-collection) to the computer's receiver over the internet. It only works one way: from the ordinary network nothing can be read or changed.
- Don't move the company's email (the MX records) to it in advance. That is done if something happens.

Level 2 uses the ordinary installation. That it works after having been turned off for a long time has not been tested yet.

## Before, during and after

### Before: on an ordinary weekday

1. **Get the hardware.** One or two computers, a switch, a USB stick of at least 8 GB and preferably two USB disks for backup. Access points for Wi-Fi if the old ones can't be reset. See the [requirements](docs/handbok/01-forberedelser.md).
2. **Write the USB stick** with one line. It lists the USB sticks, asks which one to use and erases it.

   ```sh
   # Linux or macOS
   curl -fsSL https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.sh | sh
   ```

   ```powershell
   # Windows, in PowerShell
   irm https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.ps1 | iex
   ```

3. **Take out users, groups, DNS and DHCP** with [`ec-export`](docs/export.md) from Active Directory and Entra ID. It opens a guide in the web browser that also gathers crisis documents, which can be published on the intranet. It changes nothing and takes no passwords. Then let the guide's last step [collect every day](docs/export.md#automatic-collection), encrypted, to a USB stick, separate S3 storage or a level 2 installation, whose receiver only accepts data. Otherwise repeat it every month.
4. **Gather what no program can find:** sign-in to the domain registrar, the internet provider's details, the contact list with **private** phone numbers and email addresses, insurance and important suppliers. Print it.
5. **Decide who does what.** Who may decide to start, who is the technician, and how do you reach all employees when the ordinary email and chat are down?
6. **Lock it away offline.** The USB stick and the export package in one place, the package's passphrase in another.
7. **Rehearse** once or twice a year: install, let two or three people onboard, and write down how long it took.

### During: when it has happened

**First, stop the damage.** Disconnect the old network, but don't erase anything: it may be needed for the investigation and the insurance. Call the insurance company and incident response.

| Step | Who | What happens |
|---|---|---|
| 1. Connect | Technician | Internet to the host's first network card, the new, clean switch to the second. Nothing from the old network is plugged in |
| 2. Install | Technician | Boot from the USB stick, choose the role, disk and address. Skip this if the computer was installed in advance |
| 3. Answer | Technician | Load the export package, answer the questions about name, domain, network and Microsoft 365. The conductor builds the rest and shows each step |
| 4. Check | Technician | Go through the [checklist](docs/handbok/06-kontroll.md), and add the right people to the group `admins` |
| 5. Create the users | Technician | Import from the export package or a CSV file. Everyone gets a new initial password. Go through the list first: accounts nobody recognises are left out |
| 6. Reach the employees | Management | A text message or phone call to the private numbers: what has happened, that old computers must stay off, and when and where to come |
| 7. Onboard | Technician and helpers | See below. Start with management, customer contact and pay |

**This is how every user is reached:**

1. **They get their username and initial password** in person, or over the phone by someone who recognises their voice. Never in the same message as anything else.
2. **They get a device that can be trusted.**
   - *Windows:* the computer is erased and reinstalled over the network, without questions. An old Windows computer is never connected as it is.
   - *Ubuntu:* the same, if there are not enough Windows licences or the company prefers it.
   - *Mac and other Linux:* a clean computer is connected with one command shown in the plan.
   - *Phone:* the technician emails a profile with instructions to a private address. It contains the company certificate and the VPN, and Wi-Fi settings (on Android, Wi-Fi is set up by hand with the instructions).
   - *Other devices:* open `http://clients.<domain>` on the company network and follow the steps.
3. **They sign in at `https://id.<domain>`** and create a passkey. The same passkey then opens the chat, the vault, the VPN page and, if chosen, Microsoft 365.
4. **They say hello in the chat** at `https://chat.<domain>`. That is the sign that the person is reached. Tick off the name on the list.
5. **They find the rest on the intranet** at `https://intranet.<domain>`: a contact list with everyone's phone number, role and chat, and a guide to where the services are and how to use them.

People who work remotely get the phone profile first and reach the services through the VPN. A company computer that has been connected gets its own VPN tunnel outside the office automatically.

### After: until the ordinary IT is back, and home again

1. **The first evening:** prepare the backup disks and print the recovery key (24 words). Make sure the box *left to configure* on the Plan page is empty.
2. **The first week:** follow the alerts in socd, onboard the rest, swap the backup disk and take one off site.
3. **While the ordinary systems are restored:** keep the two environments apart. Files from the old one are only brought in after they have been checked, and never programs.
4. **Moving back** is planned as an ordinary move and done by hand; there is no automatic migration back. Copy the files from the file server, save what is needed from the chat and the vault, and point the email (MX) back if it was moved. The list of users is in `company.yaml` in the environment repo.
5. **Close it down:** take a last backup and lock it in, turn off the VPN and the port forwarding, remove the phone profiles and reinstall or reset the computers. Then erase the machines.
6. **Prepare again:** write a new USB stick, run a new export and note what took time.

## How long it takes

Short answer: **with the kit prepared, expect to start onboarding users 1–2 hours after the technician has begun, and to have a company of 20–50 people working within the first one or two days.** The first figure rests partly on measurements, the second is an estimate.

### Measured

The whole installation is run automatically in virtual machines (QEMU) in GitHub Actions, every night and when the installation is changed. These are the times from the 20 passed test runs on 21 December 2026:

| Part | One machine for both (7 runs) | Conductor and host (13 runs) |
|---|---|---|
| Installation from the USB image | 46–82 s | 63–100 s |
| The whole plan, from the first question to all steps done | 112–145 s | 117–149 s |
| **From USB image to finished environment** | **2 min 48 s – 3 min 59 s** | **3 min 22 s – 4 min 20 s** |

After that the test checks that a user can get an address, reach the internet, sign in, create a passkey, open the chat and the vault, use Wi-Fi sign-in and connect through the VPN, and that the services can't be reached from the internet.

**It is a best case.** The machines are virtual, the USB stick is a disk image, a script answers all questions immediately, and there is one test user. Microsoft 365 and Windows computers are not included. The figures show that the building itself is not what takes time.

### Estimated, not tested

Nobody has timed the following with real computers and real users. The figures are our judgement, for one technician who has read the [handbook](docs/handbok/README.md):

| Part | Prepared kit (level 1) | Installed in advance (level 2) | No preparation |
|---|---|---|---|
| Get hardware, USB stick and user list | 0 | 0 | 4 hours – 2 days |
| Connect cables and boot | 15–30 min | 10–15 min | 15–30 min |
| Install one or two machines | 15–40 min | 0 | 15–40 min |
| Answer the questions, the plan builds | 15–30 min | 0 | 20–40 min |
| Check, import or update the users | 15–20 min | 10–20 min | 30–60 min |
| **Ready to onboard the first user** | **about 1–2 hours** | **about 20–40 min** | **about half a day – 3 days** |

| Then | Estimate |
|---|---|
| One user with a phone or a clean Mac or Linux computer | 5–15 min with help |
| 20 users, one technician and one helper | half a day |
| 50 users, two technicians and helpers in each group | 1–2 days |
| Reinstall a Windows computer over the network | 20–40 min per computer without supervision, several at once |
| Reinstall an Ubuntu computer over the network | about 20 min per computer without supervision (18 min in a virtual computer), several at once |
| Microsoft 365, if chosen | 1–2 hours of work, plus waiting for DNS and possibly for the domain to be released from an old tenant |

What usually decides the time is not the installation but clean computers for everyone, access to the domain's DNS and reaching people. That is what the preparations are for.

### What has not been tried yet

- The time on physical machines, and onboarding of a whole company
- Microsoft 365 against a real tenant
- Installing Windows and Ubuntu over the network on physical computers
- Phone profiles on real phones, and the automatic VPN on real Windows and Mac computers
- Restoring the whole company from backup as one continuous test
- An installed computer that has been turned off for months

So rehearse with your own computers before you rely on the times, and [tell us](https://github.com/clbi/EmergencyCompany/issues) what you measured.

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

## What's included

| Area | Contents |
|---|---|
| Network | Firewall and router, DNS, DHCP, NTP, Wi-Fi with RADIUS, WireGuard VPN that is always up outside the office, a test of the internet connection with troubleshooting help, a network map with the address and state of every part, and network settings that can be corrected afterwards |
| Identity | User directory (LDAP), sign-in with passkeys and SSO, internal PKI, secrets vault, Samba AD for Windows |
| Collaboration | Chat, file server with one share per group, a crisis intranet with a contact list and a guide to the services, email as an option: Microsoft 365 or an own server with webmail |
| Computers and phones | Windows via network install or as a VM, Ubuntu via network install with sign-in from the directory, chosen programs on both, Mac and Linux, our own client management with updates, phone profiles by email, a start page for own devices at `http://clients.<domain>` |
| Security | Hardening according to CCCP's baseline, a web application firewall, logs and alerts in socd, compliance auditing of all machines |
| Backup | Nightly backup to a store that cannot be deleted, rotating backup disks, locked cloud copy, restore of everything from the USB stick |
| Preparation | Guide that collects users, groups, DNS, DHCP and crisis documents, daily collection to USB, S3 or a one-way receiver |
| Operations | Signed releases, security updates every night and restarts in a maintenance window, the environment as code, own apps as containers |

The base environment needs no licences. Microsoft 365 and Windows are options and need their own.

The concepts are explained in [CONTEXT.md](CONTEXT.md), the plan is in [docs/plan.md](docs/plan.md) and the decisions behind it in [docs/adr/](docs/adr/).

## Development

Requires Go 1.24 and golangci-lint.

```sh
make test    # tests with the race detector
make lint    # go vet and golangci-lint
make build   # static binaries in bin/
```

The whole restore from the USB stick is tested every night in QEMU (see [image/e2e](image/e2e) and [the measured times](#measured)).

### Structure

- `cmd/dirigent`: the conductor's web GUI and plan engine
- `cmd/vardagent`: the agent on each host
- `cmd/ec-svc`: our own services (DNS, DHCP, directory, sign-in, vault and more)
- `cmd/ec-install`: the installer on the USB stick
- `cmd/ec-klient`: the agent on the Windows, Mac and Linux computers
- `cmd/ec-export`: guide that takes users, groups, DNS and DHCP out of the company's existing environment in advance and collects crisis documents, once or every day by itself (see [docs/export.md](docs/export.md))
- `cmd/ec-release`: signed releases and their SBOM (`ec-sbom.cdx.json` on every release, see [ADR 0038](docs/adr/0038-sbom.md))
- `cmd/ec-usb`: writes the latest release to a USB stick from Linux, macOS or Windows (started by the one-liners in [scripts/usb.sh](scripts/usb.sh) and [scripts/usb.ps1](scripts/usb.ps1))
- `image/`: the USB image
- `internal/`: shared packages
- `docs/adr/`: architecture decisions
