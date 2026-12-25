# 2. Installing the conductor and host

Both machines are installed from the same USB stick. If you only have one machine, see [One machine for both](#one-machine-for-both) below.

Install **the host first**: the conductor looks for hosts on the network as soon as the plan has reached the step that pairs a host, and the host shows its pairing code once it has started.

## Cabling

```
internet ── WAN card [ host ] LAN card ── switch ── conductor
                                            └──── the company's new computers, access points
```

- One of the host's cards goes to the internet (WAN), the other to the new switch (LAN).
- The conductor sits on the same switch.
- Nothing from the old network is plugged into the switch.

## Decide the addresses first

The installer asks for static addresses before the GUI asks for the IP network. The conductor and host must be **in the same network**, and that network becomes the new environment's network: the plan suggests it and refuses a network that does not contain both machines, or where either of them has the router's, the services' or DHCP's addresses.

With the network `10.20.0.0/24` the addresses become:

| What | Address |
|---|---|
| Router (set by the plan) | 10.20.0.1 |
| Host | 10.20.0.2/24 |
| Conductor | 10.20.0.3/24 |
| The services (set by the plan) | 10.20.0.10–10.20.0.25 |
| DHCP for computers | 10.20.0.100–10.20.0.249 |

![Network map with all addresses in 10.20.0.0/24](natverkskarta.svg)

The map shows which service has which address, the VPN network and what is on the internet side.

Don't use .4–.99 for anything other than fixed addresses you keep track of yourself (printers, access points).

## The installer

Boot the machine from the USB stick (often F12, F11 or Esc for the boot menu). The installer is shown directly on the screen.

First it looks for up to 30 seconds for a newer version on the internet. If there is one, and it is signed by the project, it asks whether to install it instead of the USB stick's version; answer Enter (yes). It is downloaded during the installation (just under 2 GB). Without internet, or if the download fails, the USB stick's version is installed.

**The same version on all machines.** The host has internet via the WAN card and therefore gets the new version, while the conductor usually does not. Connect the conductor to the internet during the installation (for example with the host's WAN cable, before the host is installed), or rewrite the USB stick with the latest release. The version is shown at the top of the installer and in the summary.

The questions:

1. **Which role should this machine have?** *Conductor* shows the interface and builds the environment. *Host* runs the company's services and virtual machines. *Conductor and host on the same machine* does both, see [below](#one-machine-for-both).
2. **Which disk should the system be installed on?** Everything on the disk is erased. The USB stick is not shown in the list.
3. **Hostname**. The suggestion is `dirigent` or `vard1` respectively. Only a–z, 0–9 and hyphens.
4. **Which keyboard layout does the conductor's screen use?** Only for the conductor (and conductor and host). Swedish is first; the layout is used by the GUI on the machine's own screen.
5. **How should the machine get its IP address?** Choose **Static address**. The network has no DHCP until the plan has started it.
6. **Address with prefix**, **Gateway** and **DNS server**, see the table below. The suggestions in square brackets follow the table; press Enter to accept them. Gateway and DNS are for the company's new network (LAN), not for the internet (WAN). Type `none` for no gateway or DNS.
7. **Which network card goes to the company's new network (LAN)?** Only asked if the machine has several cards. On a host the other cards get their address via DHCP, so the host's WAN card gets its address from the internet provider. On a conductor the other cards are turned off: the conductor only belongs to the company's new network and reaches the internet via the router.
8. **Summary**. Type `YES` to install.

| | Host | Conductor |
|---|---|---|
| Address | `10.20.0.2/24` | `10.20.0.3/24` |
| Gateway | `none` (the way out goes via the WAN card), suggested | `10.20.0.1` (the router), suggested |
| DNS server | `none`, suggested | `10.20.0.1`, suggested |
| LAN card | the card that goes to the switch | not asked if it only has one card |

The conductor needs a gateway and DNS to reach the internet once the router is running, for example for Microsoft 365.

When the copying is done: **remove the USB stick** and press Enter. The machine restarts from the disk.

The installer also cleans up the firmware's boot menu: it removes the entries earlier installations left behind and everything that pointed to the erased disk, shows which ones, and adds one new entry, *EmergencyCompany*. Entries for the USB stick and for other disks in the machine are kept. The firmware may add an entry of its own for the disk, often called *UEFI OS*; it is replaced at the next installation too.

Tip: watch the link lights or unplug one cable at a time to see which card is which. The cards are shown with names like `enp1s0` and their MAC address.

## After the restart

**The host** shows a box with its **pairing code** (six digits) on the console. Leave the screen on until the conductor has paired it. After five wrong codes the host shows a new code.

**The conductor** starts the GUI full screen on its own screen, already signed in. From another computer on the same switch you reach the GUI at `http://10.20.0.3:8080`. There it asks for an eight-digit **sign-in code**. The code and the address are on the conductor's console: press **Ctrl+Alt+F1** to see it and **Ctrl+Alt+F7** to get back to the GUI.

The GUI on the conductor's screen runs in Chromium, which can sign in with passkeys: on a security key in a USB port, or on a phone (choose "Use a phone" and scan the QR code). The phone needs Bluetooth on the conductor and internet on both.

### Back from other pages

On the conductor's own screen every page is shown in full screen, without tabs or an address bar. When you open a link to one of the company's services, such as the chat or socd, press **Back to the conductor** in the lower left corner of the page, or **Alt+Home**. The page you came from is as you left it, and the other pages are closed, so save what you have written there first. If a page doesn't open, the message has the same button. Alt+Home also works on a certificate warning or a PDF, where the button can't be shown.

From another computer the pages open in ordinary tabs, and there is no button.

The GUI runs over HTTP. Only use it from the new, clean network.

## One machine for both

With the role **Conductor and host on the same machine**, a single machine becomes both the conductor and the first host, that is the router ([ADR 0023](../adr/0023-dirigent-och-vard-pa-samma-maskin.md)). It needs two network cards and a screen (see the [hardware requirements](01-forberedelser.md#conductor-and-host-on-the-same-machine)).

```
internet ── WAN card [ conductor + host ] LAN card ── switch ── the company's new computers, access points
```

- Answer the questions as for a host: the address `10.20.0.2/24`, gateway and DNS `none` (the suggestions), and choose the LAN card. The installer does not offer DHCP here, since the machine becomes the router. Choose a network that the old network does not use.
- After the restart the GUI is shown full screen on the machine's screen. No pairing code is shown: the conductor pairs with the host by itself in the step that pairs a host.
- From another computer on the switch you reach the GUI at `http://10.20.0.2:8080`, with the sign-in code from the console (**Ctrl+Alt+F1**).
- The WAN card gets an address from the internet provider via DHCP; that is expected. The GUI is not reachable on that address, only on the LAN side, and the console only shows the LAN address.
- The LAN card needs a cable to a switch (with link) before `10.20.0.2` comes up on the network. Without it the GUI still works on the machine's own screen, but no other computer, access point or host can reach the machine.
- You pair more hosts as usual on the **Computers** page.

## If you make a mistake

A wrong LAN card, address, gateway or DNS server is changed afterwards, without reinstalling:

- **On the conductor's page Network**, under **Network settings**, for the conductor and for hosts that are paired. The IP network and the card to the internet from the plan are changed there too.
- **On the machine's own screen**, if the page cannot be reached or the host is not paired: press **Alt+F2** (**Ctrl+Alt+F2** from the GUI), choose **Change the settings** and answer the same questions as in the installer. **Ctrl+Alt+F7** goes back to the GUI, and **Alt+F1** to the host's pairing code.

The new settings are on trial. If you change the conductor's address, open the page on the new address from another computer within five minutes, sign in and press **Keep the new settings**. In the menu on the screen you have three minutes to type YES. Otherwise the old settings come back by themselves, also after a restart. Hosts are checked by the conductor.

If the wrong disk, role or hostname was chosen, start over by booting from the USB stick again and reinstalling. The conductor's state (answers, secrets, certificates) is then lost, so only do this before the plan has got far. A reinstalled host must be paired again.
