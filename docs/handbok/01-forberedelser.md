# 1. Preparation

## What you need

| What | Requirement | Comment |
|---|---|---|
| USB stick | At least 8 GB | The same stick is used for all machines. See the [hardware requirements](#hardware-requirements). |
| Conductor | A computer with UEFI, one network card, screen and keyboard | Only runs the GUI and the plan. A laptop is enough. |
| Host | A computer with UEFI and **two network cards** | Becomes the router and firewall and runs all services. A USB network adapter is fine as the second card. |
| *or* conductor and host on the same machine | A computer with UEFI, **two network cards**, screen and keyboard | For a small company with a single server. See [below](#conductor-and-host-on-the-same-machine). |
| Switch | A separate, clean switch for the new network | The old, infected network must not be used. |
| Internet | A cable from the internet provider (or a 4G router) to the host's WAN card | WAN gets its address via DHCP. A static WAN address is not supported yet. |
| Export package | `.zip` or `.ecx` from `ec-export`, and the passphrase | Optional but saves a lot of time. |
| Windows 11 ISO | Downloaded by the host if it has internet, otherwise a link from microsoft.com or a second USB stick | Only if Windows computers are to be installed. Ubuntu is always downloaded by the host. |

### Hardware requirements

All machines must be x86-64 (amd64). ARM, for example a Mac with an Apple processor or a Raspberry Pi, is not supported as conductor or host.

| | Minimum | Recommended |
|---|---|---|
| **USB stick** | 8 GB | 16 GB, USB 3 |
| **Conductor**, processor | 2 cores | 4 cores |
| **Conductor**, memory | 4 GB | 8 GB |
| **Conductor**, disk | 16 GB | 128 GB SSD |
| **Conductor**, other | One network card, screen and keyboard | Wired network card, screen at least 1366×768 |
| **Host**, processor | 4 cores | 8 cores with virtualisation (VT-x/AMD-V) |
| **Host**, memory | 8 GB | 32 GB |
| **Host**, disk | 64 GB | 512 GB–1 TB SSD |
| **Host**, network | Two network cards (one can be USB) | Two built-in 1 Gbit/s cards |

Add for each Windows computer that is to run as a VM on the host: **4 GB memory, 2 cores and 64 GB disk**. Also add the file server's data on the host's disk, with room for it to grow.

The figures apply to a company with up to about 50 users. The whole restore is tested every night in QEMU with the conductor on 2 cores, 3 GB memory and 8 GB disk and the host on 3 cores, 7 GB memory and 24 GB disk, without Windows and M365 (see [image/e2e](../../image/e2e)). The minimum above has some margin over that. Recommended leaves room for files, logs in socd, chat history and updates over several years.

**The USB stick.** The image is about 7 GB uncompressed, so an 8 GB stick is enough. USB 3 makes the installation noticeably faster. A second USB stick of at least 8 GB is needed for the Windows 11 ISO if the machines have no internet.

**The conductor** only runs the GUI and the plan and controls the nightly backup. An ordinary laptop is enough. If the whole company is to be restored from the cloud copy, a night's backup is first downloaded to the conductor's disk, so the disk must then hold the whole backup (roughly as much as the hosts' data).

**The host** (the first one becomes the router) runs all services: DNS, DHCP, directory, sign-in, PKI, vault, RADIUS, VPN, socd, chat, CCCP, file server and Samba AD. More hosts paired later need the same minimum but only one network card.

#### Conductor and host on the same machine

If you choose the role *Conductor and host on the same machine*, the machine needs the host's requirements plus the conductor's: at least **6 cores, 12 GB memory and 80 GB disk**, recommended 8 cores, 32 GB and 512 GB SSD. It needs two network cards and also a screen and keyboard for the GUI. The whole restore is tested this way every night too, on 4 cores, 9 GB memory and 24 GB disk.

The drawback is that the GUI can't be turned off or taken away without the company's services going down, and that restarting the conductor restarts the router. If you have two machines, two machines are still the usual choice.

**Backup disks** (USB disks swapped every week, prepared on the Backup page, see [ADR 0014](../adr/0014-backup.md)) should be at least twice as large as the hosts' data. Two or more, so that one is always kept off site.

### Requirements on the machines

- **UEFI and Secure Boot turned off.** The image is not signed. Change this in the computer's firmware settings before you boot.
- **The disk is erased.** The installer overwrites the whole disk you choose.
- **Disk controller.** The image finds NVMe, SATA, SD/eMMC, USB and virtio. A server with hardware RAID can boot from the USB stick but not from the disk after installation (see [image/README.md](../../image/README.md)). Choose another machine or put the RAID card in HBA/AHCI mode.
- **Windows VMs on the host** require the processor to have virtualisation turned on (VT-x/AMD-V in the firmware). Each VM gets 4 GB memory, 2 processors and 64 GB disk. Count on that on top of the services when you choose the host. Without virtualisation the plan skips the VMs; physical computers can still be installed over the network.

## Writing the image to the USB stick

Insert the USB stick and run one line on your own computer. Nothing needs to be downloaded or installed first.

**Linux or macOS**, in a terminal:

```sh
curl -fsSL https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.sh | sh
```

**Windows**, in PowerShell (Windows asks for administrator rights, and the program continues in a new window):

```powershell
irm https://raw.githubusercontent.com/clbi/EmergencyCompany/main/scripts/usb.ps1 | iex
```

The program lists the USB sticks, you choose one by number and confirm with `yes`. It then downloads the latest release, checks it against the signed version file and writes it straight to the stick, without saving anything on your computer. It takes 5–20 minutes depending on the internet connection and the stick. Only USB disks are listed, never the computer's own disk, and everything on the chosen stick is erased.

A new release is built every night when the code has changed and otherwise every week. An older USB stick works too: if the machine has internet when it starts, the installer fetches the latest version (see [the installation](02-installation.md#the-installer)).

## The export package (done in advance, while the environment is healthy)

`ec-export` takes users, groups, computers, DNS zones and DHCP ranges out of the company's AD and Entra ID. It changes nothing and does not include passwords, hashes, keys or data. Start it without flags and a **guide** opens in the web browser. The guide also collects **documents that are good to have in a crisis**, such as the crisis plan, the insurance policy and supplier contacts, and asks which of them all staff may read on the intranet. Best is for the customer to go through the guide once and then turn on **automatic collection** in its last step, on a computer that is always on. It then makes an encrypted package every day and puts it on USB sticks, in a separate S3 bucket or in a running EmergencyCompany (see [Automatic collection](../export.md#automatic-collection)). Otherwise run it every month as below, with `-previous` so that the documents come along. Keep the package and the passphrase apart, and at least one copy offline.

As a scheduled task, on a domain-joined Windows computer, as an ordinary domain user:

```powershell
.\ec-export-windows-amd64.exe -ad -dhcp-server dhcp01 -encrypt -previous last-month.ecx
```

All flags and what is included are in [docs/export.md](../export.md).

If you arrive after the attack and there is no package: don't run `ec-export` against a domain controller that may be compromised unless you know what you are doing. Rather add the users from a payroll list or a CSV file (see [chapter 4](04-anvandare.md)).

Print the package's `rapport.txt`. At the end of it is a checklist of what is still missing, for example sign-in at the domain registrar, the internet provider's details, Wi-Fi, line-of-business systems, printers, where the backups are and a contact list.

## Gather on site

Before you start, find out:

- **The company's domain**, for example `foretaget.se`, and who can change its public DNS (needed for M365).
- **A new IP network** that does not clash with the old one. Suggestion: `10.20.0.0/24`, or `10.30.0.0/24` if the old network was `10.20.0.0/24`.
- **Whether M365 is to be used**, and if so a global administrator in the tenant (or that you create a new tenant).
- **How the Windows computers are to be joined** (Samba AD or Entra ID, see [chapter 5](05-windows-och-m365.md)).
- **The public IP address** or a name for the VPN, if the staff are to work from home.
