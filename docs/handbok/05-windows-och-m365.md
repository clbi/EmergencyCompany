# 5. Windows, Ubuntu and Microsoft 365

All are optional. Without them the company gets network, sign-in, chat, vault, VPN, Wi-Fi, file server and logging.

## Microsoft 365

The conductor does not create the tenant and buys no licences. A human does that at Microsoft. The rest (domain, users, licences, Teams and SharePoint) the conductor does via Microsoft Graph with its own app registration. Background: [ADR 0010](../adr/0010-m365-som-tillval.md) and [ADR 0011](../adr/0011-m365-inloggning-med-passkey.md).

The choice *Microsoft 365 or not* is made early. The tenant and the sign-in at Microsoft only come when the step **Firewall and router** is done and the conductor reaches the internet through the router. If the step **Microsoft 365: connect the tenant** stays on "Microsoft 365 waits until the conductor reaches the internet through the router" for a while after the router is done: check that the conductor has the router's address (.1) as gateway and DNS (see [chapter 2](02-installation.md)). After ten minutes without contact the step fails with an error saying the same; correct it and press **Try again**.

The questions:

1. **Should the company use Microsoft 365 (email, Teams and SharePoint)?** *No* skips everything below and makes Windows join Samba AD.
2. **What is the company's Microsoft 365 tenant called?** For example `foretaget.onmicrosoft.com`. If there is no tenant: create one at microsoft.com/microsoft-365/business and buy licences (Business Premium also gives Intune). The tenant can be the old one if it is not compromised; otherwise a new one.
3. **Sign in to Microsoft 365 as global administrator** Open the address shown on any computer or phone, enter the code and sign in with the tenant's global administrator. Approve the permissions for the whole organisation. The box disappears by itself; press *I have signed in* if it doesn't.
4. **Add a TXT record for … at your DNS provider** Microsoft wants to see that the company owns the domain. Add the record where the domain's public DNS is managed and answer *The record is added*. It can take a few minutes before Microsoft sees it.
5. **Add Microsoft's DNS records for … at your DNS provider** MX, SPF, autodiscover and the Entra records. The records are also on the **Microsoft 365** page. Old MX and SPF records must be replaced. *I will do it later* is fine, but email won't arrive until they exist.
6. **Which licence should the users get in Microsoft 365?** All active users in the directory get it. Without a licence they get accounts but no email or Teams.
7. **In which country are the licences used?** `SE`.
8. **Should the users sign in to Microsoft 365 with their passkey?** *Yes, with a passkey via the company sign-in* federates the domain to the company's sign-in service: everyone signs in the same way everywhere and has no passwords at Microsoft. The sign-in service is reachable only at the office and via VPN, so from home the VPN must be up. The administrator on the onmicrosoft.com domain always signs in at Microsoft and can turn off federation if the sign-in service stops working. *Nej* (No) gives initial passwords at Microsoft; they are printed on the Microsoft 365 page.

The **Microsoft 365** page shows the tenant, DNS records, users and teams and has the button *Sync users and teams now*. Users are synced from the directory; a user removed from the directory is blocked in M365.

## Windows

[![How the computers are installed and connected](klientflode.svg)](klientflode.svg)

Background: [ADR 0003](../adr/0003-windows-anslutning.md) and [ADR 0008](../adr/0008-windows-klienter.md).

### Join

**How should the Windows computers be joined?**

- **Samba AD**: a Windows domain of our own, `ad.<domain>`, with the users from the directory. The computers are joined automatically at installation. Passwords are changed in the directory (the GUI), not in Windows. The only choice if M365 is not used.
- **Entra ID**: Microsoft's cloud directory. The user signs in with their work account the first time the computer starts, and the computer is joined then. Requires M365.

### Installation media

**Should the host download Windows 11 from Microsoft?** Windows may not be on the USB stick, but the host can download the ISO (6–7 GB) itself if it has internet:

- **Windows 11 (English, needs a licence)**: ordinary Windows 11 Pro in English (en-GB); keyboard, formats and time zone are still Swedish. Each computer needs a licence to activate. The link is fetched from Microsoft's download page the same way the Fido script does it, and this can stop working when Microsoft changes the page or blocks the download.
- **Windows 11 Enterprise Evaluation (English, 90 days)**: from Microsoft's Evaluation Center, in English (en-GB). Needs no licence but stops working 90 days after installation. An emergency solution, not for production.
- **No, I will provide the ISO myself**: see the next question.
- **Skip, no Windows computers are installed now**: the plan goes on without Windows media.

If the download fails, the next question is asked anyway so you can provide the ISO yourself.

**Where is the Windows 11 media (ISO)?** Answer with one of:

- the download link from microsoft.com/software-download/windows11 (`https://…`, valid for a day), or
- a path on the host, for example `/media/usb/Win11_24H2_EnglishInternational_x64.iso`, if the ISO is on a second USB stick in the host, or
- `skip` if no Windows computers are to be installed now.

The host downloads and unpacks the media. It takes a while.

### Physical computers over the network

When the step **Network installation of computers** is done:

1. Connect the computer to the new switch.
2. Turn off **Secure Boot** in the computer's firmware (iPXE is not signed by Microsoft). It can be turned on again afterwards.
3. Boot from the network (PXE, often F12). If Ubuntu can be installed too, a menu asks which system. Without a choice in two minutes the computer starts from its own disk.
4. **Everything on the computer's disk is erased.** The computer is installed without questions, gets the name `PC-0001`, `PC-0002` …, is joined according to the choice above and registered in client management. Count on 20–40 minutes.

### Physical computers from a USB stick

For computers that cannot boot from the network, or where Secure Boot should stay on. You need a Windows computer to make the stick, and the same Windows 11 ISO as the host uses. The steps **Windows: Samba AD** and **Windows: client management** must be done.

1. Open the **Computers** page and press *Download the settings* under **Windows from a USB stick**. Tick *Erase the computer's first disk without asking* only if the stick will never be put in a computer with something to keep. Otherwise Windows Setup asks for the disk.
2. Get [unattended-installer](https://github.com/clbi/unattended-installer), version 1.2.0 or later.
3. Run this in PowerShell as administrator, with the stick's number from `Get-Disk`. **Everything on the stick is erased.**

   ```powershell
   .\windows\New-WindowsUsb.ps1 -IsoPath C:\Win11.iso -DiskNumber 2 -ConfigPath .\emergencycompany.json
   ```

4. Connect the new computer to the company switch with a cable and boot from the stick. It has to be on the company network during the whole installation.

The computer gets a name from Windows (`DESKTOP-…`) but is otherwise like one installed over the network. The stick can be used for several computers. **The settings file and the stick hold the password of the computers' administrator account and of the account that joins them to the domain**: delete the file, and erase the stick when you are done.

### Virtual computers

**How many Windows computers should be installed as VMs on …?** 0–20. Each VM gets 4 GB memory, 2 processors and 64 GB disk on the host. Requires virtualisation in the host's processor; otherwise the step is skipped.

### Programs

Tick the programs the Windows computers should have under **Programs for the Windows computers** on the **Computers** page, and press *Save*. Others can be added with their winget id. All Windows computers get them, also those already installed. They are installed in the background once the computer has checked in, so it takes a while before they are there, and are updated every night. A program that is no longer ticked is not uninstalled.

The column *Programs* in the list of computers shows how many are installed, and *Errors* why one is not. A program added by its id fails every time if it only has an installer for one user at a time.

### Client management

`https://clients.<domain>` keeps the computers up to date (Windows Update is installed automatically at 03:00) and installs the socd agent so that the computers' logs end up in socd. The computers also audit themselves with CCCP every day and send the report to `https://cccp.<domain>`. The computers are shown on the **Computers** page in the conductor's GUI with name, Windows version, last check-in, address, whether the socd agent is installed, when the last CCCP report was sent, which programs were installed, and errors. A computer that hasn't checked in for half an hour is marked red.

## Ubuntu

Ubuntu can be installed over the network in the same way as Windows, with or without Windows in the plan. It needs no licence and has LibreOffice. Background: [ADR 0048](../adr/0048-ubuntu-over-the-network.md).

**Should Ubuntu be installed on computers over the network?** *Ubuntu 26.04 LTS Desktop (free)* makes the host download it from ubuntu.com (6–7 GB; the host needs 14 GB of free disk meanwhile and 7 GB after that). *Skip* goes on without it. To add it later, press **Change answer** at the question on the **Plan** page, or set `ubuntu.download` in `company.yaml` to `Ubuntu 26.04 LTS Desktop (free)`. The network installation starts by itself when the download is done.

Install a computer when the step **Network installation of computers** is done:

1. Connect the computer to the new switch with a cable, turn off **Secure Boot** and boot from the network (PXE, often F12).
2. Choose *Install Ubuntu* if there is a menu. If only Ubuntu can be installed, the installation starts at once. **Everything on the disk is erased**: the largest SSD, or the largest disk if there is no SSD.
3. The computer restarts by itself when it is done, after about 20 minutes, with the name `PC-0001`, `PC-0002` … Within a few minutes it shows on the **Computers** page.
4. Wait until the computer has been on for a few minutes more. The user then signs in with the user name and password from the directory. The first time has to be with the cable in.
5. Turn Secure Boot on again.

The disk is not encrypted.

Members of `admins` are administrators of the computers and can use `sudo`. There is also a local administrator, `localadmin`, for when the directory doesn't answer; the password is in the vault, under **Ubuntu: local administrator**. Without the network a user can sign in for 30 days after the last sign-in with it. Background: [ADR 0049](../adr/0049-sign-in-on-ubuntu.md).

Choose the programs the computers should have under **Programs for the Ubuntu computers** on the **Computers** page. It works as for Windows, but others are added as `apt:` and a package in Ubuntu, or `snap:` and a name in the Snap Store. Google Chrome is in neither; upload its `.deb` as your own package ([chapter 9](09-miljon-som-kod.md#programs-and-policies-for-the-computers)). Background: [ADR 0050](../adr/0050-programs-on-ubuntu.md).

An Ubuntu computer that is already installed is connected with the command in the step **Mac and Linux: connection**, and then gets the same sign-in and programs. Ubuntu Desktop lacks `curl`, which the command needs: run `sudo apt install curl` first.

## The company's own email

If the company doesn't use Microsoft 365 it can have its own email server. Answer *Yes* to **Should the company have its own email server?** The plan sets everything up, and email inside the company works as soon as the step **Email server and webmail** is done.

For email to and from others, open the page **Email**:

1. Add the **DNS records** in the table at the domain's DNS provider. *Copy* gives the exact values. Remove the old MX records, otherwise some of the email still goes to the old server. Press **Check again** until all are *In place*.
2. If the page says so, forward TCP 25 in the internet provider's router to the address given.
3. Ask the internet provider to set the reverse name (PTR) of the company's public address to `mail.<domain>`. Many email servers refuse email without it.
4. If *Email out* says *Blocked*, the internet provider stops outgoing email. Ask them to open it, or enter a relay under **Send through another email server**.
5. Send a test email from the page, and answer it from outside.

What the staff get:

- The **webmail** at `https://mail.<domain>`, with the same passkey as everything else. The address is the one on the Users page, and `username@<domain>` always works too. Pictures from the internet are shown only when the reader asks for them, and there is a warning when a sender outside the company uses the name of someone in it.
- Every **group** has an address, `group@<domain>`. Its members see its mailbox below their own in the webmail, and answer from the group's address there. Email to `postmaster@` and `abuse@` goes to `admins`.
- An **email program** or phone can use IMAP (`mail.<domain>`, port 993) and SMTP (port 465) with the whole address as the username and the password from the directory.

The webmail and the email programs work on the company network and over the VPN, not from the internet. The mailboxes are in the nightly backup. Old email is not brought in. The conductor sends phone profiles from `noreply@<domain>`, which cannot be answered. If the answer is changed to *No* the server is stopped but the mailboxes stay on the host. The decisions are in [ADR 0032](../adr/0032-local-email.md) and [ADR 0046](../adr/0046-our-own-webmail.md).
