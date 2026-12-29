# 6. Checking the result

Go through the list from an ordinary computer connected to the new switch, not from the conductor. The computer must trust the company CA (`http://<conductor>:8080/foretags-ca.crt` or `https://pki.<domain>/ca.crt`).

## The plan

- [ ] All steps on the **Plan** page are done or deliberately skipped. No step is in the failed state.
- [ ] The box above the steps says that everything is configured ([What is left to configure](03-planen.md#what-is-left-to-configure)).
- [ ] The summary in **Sign-in and services are ready** has been photographed or printed.

## The network

- [ ] The computer gets an address in .100–.249 via DHCP, with gateway and DNS on the router (.1).
- [ ] `nslookup id.<domain>` answers with .10 and `nslookup www.google.com` answers.
- [ ] **Test the connection** on the conductor's **Internet** page says that the connection works.
- [ ] The map on the conductor's **Network** page says that everything that can be tested is reached, and the addresses are the expected ones.
- [ ] Web pages on the internet can be opened.
- [ ] From the internet (for example a phone on 4G) neither the conductor's GUI nor any service answers. Only the VPN is open, and TCP 25 if the company has its own email server.

## Sign-in and services

- [ ] You can sign in at `https://id.<domain>` with an initial password and create a passkey.
- [ ] `https://chatt.<domain>`: sign-in with passkey works. Each group you are in has a channel, and a message shows up right away for someone else in it.
- [ ] A computer with the client agent has got the shortcut *Chat* within a few minutes: on the desktop and in the Start menu on Windows, in Applications on a Mac. It opens `https://chatt.<domain>`. On Linux the chat is among the bookmarks in the browser.
- [ ] `https://intranet.<domain>`: an ordinary user can sign in, the contact list has phone numbers and roles, and a name in the Chat column opens a chat with that person. The published crisis documents are under Documents and can be opened.
- [ ] `https://valv.<domain>`: the entry for RADIUS exists, and a member of `admins` sees *The services' passwords*.
- [ ] The **Computers** page in the conductor: all hosts answer and no services are red. The bars for CPU and memory on each host show the load right now and turn red at 90 %; a host that stays there needs fewer services or more memory.
- [ ] Wi-Fi: a phone connects with username and password (EAP-TTLS, PAP).
- [ ] A phone profile emailed from the Users page installs on a phone, which then reaches `https://chatt.<domain>` over 4G with the VPN on.
- [ ] `https://vpn.<domain>`: a phone adds a device, scans the QR code and reaches `https://chatt.<domain>` over 4G.
- [ ] `\\filer.<domain>\gemensam` and `\\filer.<domain>\hem` open with username and password from the directory.
- [ ] `https://soc.<domain>`: a member of `admins` can sign in with their passkey, and there are logs from the conductor, the host and the services.

## Windows (if chosen)

- [ ] An installed computer has the name `PC-000n` and can be signed in to with an account from the directory (Samba AD) or the work account (Entra ID).
- [ ] The computer is shown with logs in socd.
- [ ] The computer has a time in the column *Hardened* on the Computers page and no hardening error. Hardening runs once a day and after every new version ([ADR 0016](../adr/0016-hardning.md)). Mac and Linux computers are checked the same way.
- [ ] The Windows computer shows *encrypted* or *encrypting* under BitLocker. The password for the local administrator account `ec-admin` and the BitLocker key are shown with *Show* on the same row; the built-in administrator is disabled.
- [ ] On the Computers page the column *VPN* says *at the office* for a computer on the office network. If it is taken home (or connected to a mobile hotspot) it says *up* with an address within a minute or so, and `https://chatt.<domain>` can be opened.

## Ubuntu (if chosen)

- [ ] An installed computer has the name `PC-000n`, shows on the Computers page and can be signed in to with an account from the directory.
- [ ] A member of `admins` can run `sudo id` on it, and someone else can't.
- [ ] The programs chosen for the Ubuntu computers are counted as installed in the column *Programs*.

## The company's own email (if chosen)

- [ ] On the **Email** page all DNS records are *In place*, *Email out* is open or goes through a relay, and the reverse name is right.
- [ ] An email from an address outside the company shows up in the webmail at `https://mail.<domain>`, and the answer arrives without ending up as spam.

## Microsoft 365 (if chosen)

- [ ] The **Microsoft 365** page shows the domain as verified and the users as synced.
- [ ] A user signs in at office.com (with passkey if federation was chosen).
- [ ] Email from the internet arrives (MX at the DNS provider).

## Handover

- [ ] The customer has chosen on the **Updates** page when and how often machines and services may restart (Sundays at 05:00 from the start), and if new versions are installed by themselves then or only when someone says so. With the second choice someone has to look there: *new version* is shown next to **Updates** in the menu on every page.
- [ ] The customer's IT manager is in `admins`, has a passkey and can sign in to the conductor, the vault and socd.
- [ ] The initial passwords have been handed over in person.
- [ ] The group `admins` contains only those who should be there.
- [ ] The customer knows that the conductor can be turned off without affecting the services. Keep it anyway: it is needed to add users and runs the nightly backup, and its state is needed if anything is to be rebuilt.
- [ ] The export package and the USB stick are taken along or left locked away.
- [ ] If the receiver for collected packages is on (Export package page), a package has arrived. If it is not used, it is off.
