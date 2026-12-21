# 5. Windows and Microsoft 365

Both are optional. Without them the company gets network, sign-in, chat, vault, VPN, Wi-Fi, file server and logging.

## Microsoft 365

The conductor does not create the tenant and buys no licences. A human does that at Microsoft. The rest (domain, users, licences, Teams and SharePoint) the conductor does via Microsoft Graph with its own app registration. Background: [ADR 0010](../adr/0010-m365-som-tillval.md) and [ADR 0011](../adr/0011-m365-inloggning-med-passkey.md).

The choice *Microsoft 365 or not* is made early. The tenant and the sign-in at Microsoft only come when the step **Brandvägg och router** (Firewall and router) is done and the conductor reaches the internet through the router. If the step **Microsoft 365: anslut tenanten** (connect the tenant) stays on "väntar tills dirigenten når internet" (waiting until the conductor reaches the internet) for a while after the router is done: check that the conductor has the router's address (.1) as gateway and DNS (see [chapter 2](02-installation.md)). After ten minutes without contact the step fails with an error saying the same; correct it and press **Försök igen** (Try again).

The questions:

1. **Ska företaget använda Microsoft 365?** (Should the company use Microsoft 365?) *Nej* (No) skips everything below and makes Windows join Samba AD.
2. **Vad heter företagets Microsoft 365-tenant?** (What is the company's Microsoft 365 tenant called?) For example `foretaget.onmicrosoft.com`. If there is no tenant: create one at microsoft.com/microsoft-365/business and buy licences (Business Premium also gives Intune). The tenant can be the old one if it is not compromised; otherwise a new one.
3. **Logga in i Microsoft 365 som global administratör.** (Sign in to Microsoft 365 as global administrator.) Open the address shown on any computer or phone, enter the code and sign in with the tenant's global administrator. Approve the permissions for the whole organisation. The box disappears by itself; press *Jag har loggat in* (I have signed in) if it doesn't.
4. **Lägg in en TXT-post hos er DNS-leverantör.** (Add a TXT record at your DNS provider.) Microsoft wants to see that the company owns the domain. Add the record where the domain's public DNS is managed and answer *Posten är inlagd* (The record is added). It can take a few minutes before Microsoft sees it.
5. **Lägg in Microsofts DNS-poster.** (Add Microsoft's DNS records.) MX, SPF, autodiscover and the Entra records. The records are also on the **Microsoft 365** page. Old MX and SPF records must be replaced. *Jag gör det senare* (I'll do it later) is fine, but email won't arrive until they exist.
6. **Vilken licens ska användarna få?** (Which licence should the users get?) All active users in the directory get it. Without a licence they get accounts but no email or Teams.
7. **I vilket land används licenserna?** (In which country are the licences used?) `SE`.
8. **Ska användarna logga in i Microsoft 365 med sin passkey?** (Should the users sign in to Microsoft 365 with their passkey?) *Ja* (Yes) federates the domain to the company's sign-in service: everyone signs in the same way everywhere and has no passwords at Microsoft. The sign-in service is reachable only at the office and via VPN, so from home the VPN must be up. The administrator on the onmicrosoft.com domain always signs in at Microsoft and can turn off federation if the sign-in service stops working. *Nej* (No) gives initial passwords at Microsoft; they are printed on the Microsoft 365 page.

The **Microsoft 365** page shows the tenant, DNS records, users and teams and has the button *Synka användare och team nu* (Sync users and teams now). Users are synced from the directory; a user removed from the directory is blocked in M365.

## Windows

[![How the computers are installed and connected](klientflode.svg)](klientflode.svg)

Background: [ADR 0003](../adr/0003-windows-anslutning.md) and [ADR 0008](../adr/0008-windows-klienter.md).

### Join

**Hur ska Windows-datorerna anslutas?** (How should the Windows computers be joined?)

- **Samba AD**: a Windows domain of our own, `ad.<domain>`, with the users from the directory. The computers are joined automatically at installation. Passwords are changed in the directory (the GUI), not in Windows. The only choice if M365 is not used.
- **Entra ID**: Microsoft's cloud directory. The user signs in with their work account the first time the computer starts, and the computer is joined then. Requires M365.

### Installation media

**Ska värden ladda ned Windows 11 från Microsoft?** (Should the host download Windows 11 from Microsoft?) Windows may not be on the USB stick, but the host can download the ISO (6–7 GB) itself if it has internet:

- **Windows 11 (engelska, kräver licens)**: ordinary Windows 11 Pro in English (en-GB); keyboard, formats and time zone are still Swedish. Each computer needs a licence to activate. The link is fetched from Microsoft's download page the same way the Fido script does it, and this can stop working when Microsoft changes the page or blocks the download.
- **Windows 11 Enterprise Evaluation (engelska, 90 dagar)**: from Microsoft's Evaluation Center, in English (en-GB). Needs no licence but stops working 90 days after installation. An emergency solution, not for production.
- **Nej, jag anger ISO:n själv** (No, I'll provide the ISO): see the next question.

If the download fails, the next question is asked anyway so you can provide the ISO yourself.

**Var finns Windows 11-mediet (ISO)?** (Where is the Windows 11 media?) Answer with one of:

- the download link from microsoft.com/software-download/windows11 (`https://…`, valid for a day), or
- a path on the host, for example `/media/usb/Win11_24H2_Swedish_x64.iso`, if the ISO is on a second USB stick in the host, or
- `hoppa över` (skip) if no Windows computers are to be installed now.

The host downloads and unpacks the media. It takes a while.

### Physical computers over the network

When the step **Windows: nätverksinstallation** (network installation) is done:

1. Connect the computer to the new switch.
2. Turn off **Secure Boot** in the computer's firmware (iPXE is not signed by Microsoft). It can be turned on again afterwards.
3. Boot from the network (PXE, often F12).
4. **Everything on the computer's disk is erased.** The computer is installed without questions, gets the name `PC-0001`, `PC-0002` …, is joined according to the choice above and registered in client management. Count on 20–40 minutes.

### Virtual computers

**Hur många Windows-datorer ska installeras som VM:ar?** (How many Windows computers should be installed as VMs?) 0–20. Each VM gets 4 GB memory, 2 processors and 64 GB disk on the host. Requires virtualisation in the host's processor; otherwise the step is skipped.

### Client management

`https://klient.<domain>` keeps the computers up to date (Windows Update is installed automatically at 03:00) and installs the socd agent so that the computers' logs end up in socd. The computers also audit themselves with CCCP every day and send the report to `https://cccp.<domain>`. The computers are shown on the **Datorer** (Computers) page in the conductor's GUI with name, Windows version, last check-in, address, whether the socd agent is installed, when the last CCCP report was sent, which programs were installed, and errors. A computer that hasn't checked in for half an hour is marked red.
