# 3. The plan in the GUI

The **Plan** page shows all steps with their state (waiting, running, done, failed, waiting for answer) and a box for each open question. At the top there is one cell per step: it fills while the step runs and stays lit when it is done, blinks yellow when the step waits for an answer and turns red when it has failed. Point at a cell to see which step it is, and click it to go there. Point at an entry in the menu to see what the page is for. Steps without dependencies on each other run at the same time, so the questions don't always come in the same order. Everything you answer is saved on the conductor; if the conductor is restarted the plan continues where it was. Below the steps is **Answered questions**. There an answer can be changed with **Change answer** as long as no other step has finished with it; the step that asked the question then asks it again with the old answer as the suggestion, and the steps that used the answer are rerun. The IP network and the network cards are changed on the **Network** page instead once the router has finished, see [chapter 2](02-installation.md#if-you-make-a-mistake). The IP network can be changed until the Windows domain (Samba AD) has been created or the first computer is in client management. The domain name is used by almost all steps from **Firewall and router** onwards, so it can only be corrected until the router has finished; after that only reinstallation remains. So read through the answer before you send it.

The whole flow with all steps, questions and dependencies is in the [flowchart](installationsflode.svg).

A step that fails gets the button **Try again**. See [Troubleshooting](08-felsokning.md).

Below, each question is given as it appears in the GUI.

## Start with the export package

If you have an export package: open the **Export package** page before you answer anything. Choose the file and enter the passphrase if it is encrypted (`.ecx`). If the USB stick got packages from the automatic collection, they are already listed under *Packages from the scheduled collection*: enter the passphrase and press **Load and start** on the newest one from **before** the attack. The accounts are then created as soon as the directory is running, and the initial passwords are shown at the top of the page. The company's name and domain are then filled in as suggestions for the questions.

The network is not suggested from the package but from the installation's addresses. If the conductor or host is in the old network, the page shows a warning and suggests another network; then move them to that network under **Network settings** on the Network page if the old network is still on the same cable.

The page also shows internal DNS names that pointed to the old network, DHCP reservations (often printers), computers per operating system and the checklist of what is gathered by hand.

**Crisis documents** on the same page lists the documents from the package. Read the crisis plan and the insurance policy first. Documents can also be added there without a package. The ones ticked under *On the intranet* are published as soon as the intranet is running; go through the choices, since the package may be old.

## The questions, step by step

### The company's details

- **What is the company called?** Shown in interfaces and M365.
- **Which domain name should the new environment use?** For example `foretaget.se`. All internal names become `<service>.foretaget.se` (`id`, `chatt`, `valv`, `vpn`, `pki`, `soc`, `deploy`, `ad`, `klient`, `filer`, `mail`), and email and M365 use the same domain. Use the company's real domain, not a made-up one.

### Pair host

The conductor looks for hosts on the network. The step shows "looking for hosts on the network…" until the host has started. If the conductor and host run on the same machine they pair by themselves, and the step asks nothing.

- **Several hosts were found. Which should be paired first?** Only if several hosts respond. Choose the one with two network cards; it becomes the router and runs the plan's services. More hosts (for example a more powerful machine for VMs, or the backup host) are paired on the **Computers** page under *Add host*, with the code from their screen. If socd is running they start sending their logs there immediately; otherwise they are connected when the step Loggning och larm (Logging and alerts) runs.
- **Enter the code shown on the screen of the host …** Six digits from the host's console. The code proves that it is the right machine.

### Network plan

- **Which IP network should the new environment use?** The question comes when the host is paired. The suggestion is the network the conductor and host were installed in, for example `10.20.0.0/24`; take it. A network that does not contain both machines is refused with an error saying which address doesn't fit. Between /16 and /27, private. The router gets the first address, the services .10–.25 and DHCP .100–.249.

### Firewall and router

- **Which network card on … goes to the company's new network (LAN)?** The suggestion is the card the conductor reaches the host on. The computers are connected here and get their address via DHCP.
- **Which network card on … goes to the internet (WAN)?** The suggestion is the card that has a route to the internet. Everything that comes in here is stopped by the firewall, except VPN (UDP 51820), email (TCP 25) if the company chose its own email server, and the receiver for collected packages (TCP 7446), which can be turned off on the Export package page. The card the conductor reaches the host on is refused, since it is on the company network.

The **Internet** page tests the internet connection from a card on the host, also before you have answered. Use it if you are unsure which card is WAN; a card without a cable is marked *no cable* in the question.

The **Network** page shows a map of what has been built so far: the internet, the router, the hosts and every service, with the address of each and whether the conductor reaches it.

If the host has only one card the step fails with "the router needs two". Plug in a USB network adapter, restart the host and press **Try again**.

After that **DNS**, **Time server (NTP)**, **User directory (LDAP)** and **DHCP** start without questions. The step **The network is ready** says which addresses the computers get.

### The company's certificates, sign-in and vault

**Company certificates (PKI)**, **Sign-in service with passkeys** and **Secrets vault** start without questions. The company CA can be downloaded at `https://pki.<domain>/ca.crt` or from the conductor at `/foretags-ca.crt`. Computers and phones must trust it to avoid certificate warnings.

When the sign-in service is running: add yourself to the group `admins` under **Users**. Then you can sign in to the conductor with your account and your passkey (see [chapter 4](04-anvandare.md)).

### Wi-Fi, chat and socd

Start without questions:

- **Wi-Fi sign-in (RADIUS)**: set the access points to WPA2/WPA3-Enterprise with the router's address as RADIUS server, port 1812. The secret is in the vault under *RADIUS for the Wi-Fi access points*. Users choose EAP-TTLS with PAP, the server name `radius.<domain>` and the company CA.
- **Chat** at `https://chatt.<domain>`. Everyone in the directory can sign in with their passkey, and each group has a channel of its own. Members of `admins` are its administrators. There is nothing to set up.
- **Logging and alerts (socd)** at `https://soc.<domain>`. Sign in with your passkey (group `admins`); a fallback password is in the vault under **The services' passwords**. See [chapter 7](07-larm.md).
- **Compliance and vulnerabilities (CCCP)** at `https://cccp.<domain>`. Sign in with your passkey (group `admins`); the fallback account `admin` is in the vault under **The services' passwords**. The conductor and the hosts audit themselves every day and send a report and a program list there, and the clients do so via client management. There you see each machine's score, which checks are not met, known vulnerabilities and what to patch first.

### VPN (WireGuard)

- **Which address reaches the VPN from the internet?** The company's public IP address or a name pointing to it. The suggestion is the WAN card's address. If the host sits behind the internet provider's router (the WAN address is private, for example 192.168.x.x), UDP 51820 must be forwarded to it, and you answer with the public address.

The company's computers (Windows, Mac and Linux with the client agent) then get their own tunnel automatically. It is up from boot as soon as the computer is outside the office, and taken down on the office network, by cable or Wi-Fi ([ADR 0018](../adr/0018-vpn-alltid-uppe.md)). The users do nothing. Phones and personal devices are added at `https://vpn.<domain>`, where the user scans the QR code in the WireGuard app.

### Microsoft 365, Windows and file server

The question about **Microsoft 365** comes early, right after the company's details. The rest of the M365 questions come when the router gives the conductor internet. The **Windows** questions come when the directory is running. They are described in [chapter 5](05-windows-och-m365.md).

### Email

- **Should the company have its own email server?** Asked right after the question about Microsoft 365, and only if the answer there was *No*. *Yes* gives everyone in the directory a mailbox and a webmail at `https://mail.<domain>`. Choose *No* if the company's email is somewhere else and still works. See [The company's own email](05-windows-och-m365.md#the-companys-own-email).

### File server

**File server** starts without questions at `\\filer.<domain>`, with one share per group in the directory, `\\filer.<domain>\gemensam` (common) and everyone's own `\\filer.<domain>\hem` (home).

### Sign-in and services are ready

The last step summarises all addresses. Take a picture of it or print the page.

## What is left to configure

Some things can only be done by hand, for example setting up the access points, preparing the backup disks and forwarding the VPN port. The box **left to configure**, above the steps on the **Plan** page, lists them with what to do and links to where it is done. An item appears when the step it belongs to is done, and only if it applies: without Wi-Fi there is nothing about access points. The box opens by itself when all steps are done.

- The conductor ticks off what it can see for itself: administrators, users, backup disks and the M365 licence. *Not needed* hides such an item from what is left.
- The rest you tick off with *Mark as done*. The marks are saved on the conductor, and *Undo* takes one back.

When nothing is left the box says "The installation is done and everything is configured". Then go through [Checking the result](06-kontroll.md).
