# 8. Troubleshooting

The error messages of the conductor and the installer are in English.

## General

- A failed step shows the error in the GUI. Fix the cause and press **Try again**. Steps that depend on it start when it is done.
- The conductor saves answers and state. Restarting the conductor or the host does no harm; the plan continues.
- A wrong answer is changed under **Answered questions** on the Plan page, as long as no other step has finished with it (see [chapter 3](03-planen.md)). If the answer has already been used the list says by which steps, and then the conductor and host must be reinstalled. Network cards, addresses and the IP network are changed on the **Network** page instead, or on the machine's own screen with **Alt+F2** ([chapter 2](02-installation.md#if-you-make-a-mistake)).
- Once socd is running all logs are there, searchable, including those from the build (they are buffered until socd answers).
- The conductor and hosts are hardened ([ADR 0016](../adr/0016-hardning.md)). The conductor's GUI is reached only on port 8080, git on 8443, and everything else into the conductor is closed. The hosts only let in the host agent (7443) and the ports the services on them need. If a service doesn't answer from the network but is running: look for lines with `ec-firewall denied` (older versions: `ec-brandvagg nekad`) in the host's log in socd, where the blocked port shows. A local account is locked for 15 minutes after five wrong passwords, and an idle shell is logged out after 15 minutes.
- When a service doesn't start, the step's error shows the last lines of the service's log. The whole log for each service is on the **Computers** page (*Show log*), even before socd is running. A service's log follows new lines while you are at its end, and stands still when you scroll up to read; scroll back to the end to follow it again. The conductor's log is fetched when you open it: hide and show it to get new lines. You never need a shell on the host.
- Stuck on another page on the conductor's own screen? Press **Back to the conductor** in the lower left corner, or **Alt+Home** ([chapter 2](02-installation.md#back-from-other-pages)). In versions without the button, **Alt+F4** closes the page.

## The installation

| Symptom | Cause and remedy |
|---|---|
| The machine doesn't boot from the USB stick | UEFI is required and Secure Boot must be turned off. |
| "found no disk to install on" | No internal disk is visible. Check the disk controller (RAID mode → AHCI/HBA). |
| Boots from the USB stick but not from the disk after installation | The disk controller is missing in the initrd (for example hardware RAID). Use another machine. |
| "an installation is already running on another screen" | The installer runs both on the screen and on the serial port. Use the one that is already running. |

## Pairing the host

| Symptom | Cause and remedy |
|---|---|
| The step stays on "pairing with the host on the same machine…" for a long time | The host agent hasn't started. Look at the console (**Ctrl+Alt+F1**) or run `journalctl -u ec-vardagent`; after two minutes the step shows what it is waiting for. |
| The step stays on "looking for hosts on the network…" for a long time | The host hasn't started yet, isn't on the same switch as the conductor, or the conductor and host are in different networks. Check the cables and the addresses from the installation. |
| "wrong code, try again" | Read the code from the host's screen again. After five errors the host shows a new code. |
| An extra host doesn't show under *Add host* | The same causes as above. The host announces itself every five seconds; the page refreshes every ten. |
| The host shows as "not responding" on the Computers page | It is turned off or has lost the network. The services on the router host are not affected by an extra host. |

## The network

**Internet doesn't work?** Open the **Internet** page and press **Test the connection**. It tests from the host's WAN card and outwards (cable, address, the provider's router, the internet, DNS, web pages, certificates, the clock) and, when the router is running, also through the router as the computers do. Start with the first check that failed and follow *What to try*. The test changes nothing and works as soon as the host is paired.

**Which part doesn't answer?** Open the **Network** page. The map shows the address of every part and tries it again every 15 seconds. What is wrong is listed above the map; begin with the first line, since a router or host that is down takes its services with it. Press a part to see its name in the DNS, the port that was tried and the network cards. The conductor tries from its own place in the network, so a computer behind a broken cable or switch, or one that asks another DNS, can still have trouble when everything is green.

| Symptom | Cause and remedy |
|---|---|
| "the router needs two" | The host has only one card. Plug in a USB network adapter, restart the host, **Try again**. |
| The web browser says `DNS_PROBE_FINISHED_NXDOMAIN` for the company's addresses, but the Network page is green | The computer asks another DNS than the company's. Connect it to the new switch, turn off other networks such as the old Wi-Fi, and let it get its address and DNS by itself (DHCP). `nslookup intranet.<domain>. 10.20.0.1` asks the company's DNS straight: if that works, the fault is in the computer's DNS setting or in *secure DNS* in the browser. |
| The same on the conductor's own screen | With the conductor and host on the same machine, older versions asked the internet provider's DNS. Update on the **Updates** page, or open the addresses on a computer in the company network. |
| LAN and WAN swapped | The computers get no address and internet doesn't get out. Change the cards under **Network settings** on the Network page: when you choose one card the other changes place by itself. If the page cannot be reached, move the cables instead, or change the LAN card on the machine's screen (**Alt+F2**) and then the WAN card on the page. The plan refuses WAN on the card the conductor reaches the host on, which catches the most common mix-up. |
| "the conductor was installed with the address …, which is not in …" | The answer to the network question doesn't contain the machines. Take the suggestion, which is the network from the installation, or change the machines' addresses on the Network page. |
| "… has the address …, which the router is to have", or a service or DHCP | The conductor or host was installed with .1, .10–.25 or an address in the DHCP range. Give that machine .2 or .3 respectively under **Network settings** on the Network page. |
| The conductor's page cannot be reached after a change of the network settings | Wait five minutes: the old settings come back unless someone confirms the new ones. Otherwise press **Alt+F2** on the machine (**Ctrl+Alt+F2** from the GUI). The menu shows the settings and the cards, and changes them. |
| The Network page says that the IP network cannot be changed | The Windows domain has been created, there are computers in client management, or there are users' own devices in the VPN. Remove the devices on the VPN page and add them again afterwards. After the Windows domain or the first computer only a new installation helps. |
| The conductor shows an address from the old or external network | The conductor has a second card with a cable that got an address via DHCP. Conductors installed from this version turn their other cards off. On an older installation, unplug that cable: the conductor reaches the internet via the router. |
| "Pair host" stands still at "waiting for the host agent to start" | The conductor cannot reach the host agent on its LAN address. On a machine that is both conductor and host, installed from an older version, the LAN address only comes up when the LAN card has a cable with link: connect it to the switch and the step goes on by itself. The message shows the error after half a minute. Read the conductor's log under **Show the conductor's log** on the Computers page. |
| Computers get no address | Are they on the new switch? Is there another DHCP server (a 4G router, the old network) on the same switch? |
| "{service} does not start. Last lines of the log for {service}: …" | Read the log lines in the error, or the whole log on the Computers page. The most common cause is that an address in .10–.25 is already used by something else on the switch. |
| `https://cccp.<domain>` is a blank page, or says "CCCP Server is not answering" | The CCCP server is starting, or cannot start because its database or the sign-in service does not answer. Older versions showed a blank page, and also stood still while a backup read the vulnerability database. Wait a few minutes, then see that **Sign-in service** is green on the Network page and read the log for `cccp` and `cccp-db` on the Computers page. |
| Internet doesn't work for the computers | Run the test on the **Internet** page. The most common cause is that the WAN card has no address from the internet provider. A static WAN address is not supported yet. |
| Internet stopped working after a change of provider or to a 4G router | The company's DNS still asks the old provider's DNS servers. The **Internet** page shows it under *The company's DNS*, with the button **Set up the company's DNS again**. |

## Updates

| Symptom | Cause and remedy |
|---|---|
| The **Updates** page says that it could not look for new versions | The conductor has no internet. Run the test on the **Internet** page. |
| "Could not look for new images" on a host | The host has no internet, a registry is down or refuses, or the host agent is older than the conductor and gets the function with the next update. The services keep running as they are. |
| An update seems to stand still | *Ongoing update* on the **Updates** page shows the step, how long it has taken and what it waits for. A machine gets 15 minutes to come back after a restart, and a running backup is waited for up to two hours. While the conductor restarts, the page comes back by itself. |
| "The conductor restarted before the update was done" | The power was lost or the conductor was restarted by hand. The steps under *Latest update* show how far it came. Press **Update now** again. |
| **Update now** says that the plan is running a step or that a backup is running | Wait until it is done and press again. |
| "{host}: the host agent did not answer with version …", and the services on the host have stopped | An error in versions up to v2026.12.29: the containers were stopped with the host agent. Reboot the host; the services start again. Then press **Look now** and **Update now** on the **Updates** page right after the reboot, before anything else is changed. |
| "{host}: the kernel in {version} is missing" | An error in versions up to v2026.12.28. Press **Look now** on the **Updates** page so that a newer version is downloaded, then **Update now**. |
| "The update stopped before the conductor had …" | The new version didn't start on the conductor and it went back to the previous one, or the power was lost. Read the conductor's log on the Computers page and try **Update now** again. |
| socd says "{machine} has not had security updates in three days" | Press **Look now** on the **Updates** page. The machine tries again at once, and the reason is shown under *What was checked* if it fails. If the machine is often off at 04:00, set another time under *When to look for updates*. |
| A service "did not start with the new version" | Read its log on the Computers page. |

## The company's own email

| Symptom | Cause and remedy |
|---|---|
| Email from others doesn't arrive | On the **Email** page all DNS records are to be *In place*. If they are, TCP 25 doesn't reach the router: forward it in the internet provider's router, or ask the provider to open it. |
| Email to others stays under *Waiting to be delivered* | The column *Latest problem* says why. "Blocked" under *Email out* means that the internet provider stops TCP 25: ask them to open it, or enter a relay at the bottom of the page. |
| Email to others is refused or ends up as spam | SPF, DKIM and DMARC are to be *In place* and the reverse name (PTR) is to be `mail.<domain>`; the internet provider sets it. A new address may still be regarded as spam for the first weeks. A relay avoids it. |
| The webmail doesn't open from home | It is only reachable on the company network and over the VPN. |
| The webmail does not take a file | An email can have 25 MB of files. Put larger ones on the file server. |

## Microsoft 365

| Symptom | Cause and remedy |
|---|---|
| "the conductor cannot reach Microsoft" | The conductor lacks the router's address (.1) as gateway and DNS, or the router has no internet via the WAN card (test it on the **Internet** page). Fix it and press **Try again**. |
| "the sign-in is not confirmed by Microsoft yet" | The code hasn't been entered or the permissions haven't been approved for the whole organisation. |
| "Microsoft does not see the record yet" | The DNS change hasn't propagated. Wait a few minutes and answer again. |
| The users can't get into M365 with passkey from home | The sign-in service is only reachable internally; they must have the VPN up. The global administrator on onmicrosoft.com can turn off federation. |

## Ubuntu

| Symptom | Cause and remedy |
|---|---|
| The step **Ubuntu: installation media** fails | The host doesn't reach releases.ubuntu.com, or the disk is full. Correct it and press **Try again**. |
| The computer started from its own disk instead of being installed | Nobody chose in the menu within two minutes. Boot from the network again. |
| An installed Ubuntu computer doesn't show on the Computers page | It hasn't reached client management yet and tries every 30 seconds. Check that the cable is in the new switch. Sign in as `localadmin` and run `journalctl -u ec-connect` to see why. |
| A user can't sign in to an Ubuntu computer | Try the same password at `https://id.<domain>`. If it works there, connect the cable, since the first sign-in on a computer needs the network, and look for *sign-in with the directory* under *Errors* on the Computers page. Then sign in as `localadmin` and run `id <user>`: if the user doesn't exist, `journalctl -u sssd` says why. After five wrong passwords the user is locked for 15 minutes. |
| A program is not installed on an Ubuntu computer | The reason is under *Errors* on the Computers page. *Unable to locate package* and *not found* mean that the name is wrong. |

## Windows

| Symptom | Cause and remedy |
|---|---|
| The computer doesn't boot from the network | Secure Boot is on, or PXE is turned off in the firmware. |
| `PXE-E16: No valid offer received` | DHCP answers but says nothing about where to boot, so the network installation is not running. **Network installation** should be on the Network page. If it isn't, check on the Plan page that Windows or Ubuntu is chosen and that the step **Network installation of computers** is done. |
| `PXE-E18: Server response timeout` | No DHCP answers. The computer is on the wrong switch, or on the wrong bridge if it is a virtual computer, or DHCP is not running. |
| `Access Denied` after `NBP file downloaded successfully` | Secure Boot is on. Turn it off in the firmware. In a Proxmox VM: press Esc at the start, then Device Manager, Secure Boot Configuration. |
| The download of the ISO fails | The link from Microsoft is valid for a day. Get a new one and answer again. |
| "the domain controller is not responding" | Samba AD's first start takes a minute or so. **Try again**. |
| The user can't sign in to a Samba AD computer | The password is changed in the directory and synced every minute. Wait a minute after a new password. |
| No Windows VMs are installed | The host lacks virtualisation (VT-x/AMD-V in the firmware). |
| A computer has *error* in the VPN column | The error is in the column Errors. *WireGuard for Windows is not installed yet* goes away after the next check-in at the office. If the tunnel doesn't come up from home: check that UDP 51820 reaches the router and that the address in the VPN step is the public one. |
| A computer says *uppe* (up) although it is at the office | The computer can't find client management at its LAN address. Check that client management is running; the agent asks again within ten minutes. The tunnel works at the office too, but the traffic takes a detour through the router. |
