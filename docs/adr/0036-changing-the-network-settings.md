# 36. Changing the network settings afterwards

Status: decided (Claes asked to be able to change the network settings when something was entered wrong; the details are Claude's assumptions)

## Context

The LAN card, address, gateway and DNS server are entered in the installer, before there is anything to test them against. The plan then asks for the IP network and the card to the internet. A mistake in either could only be corrected by reinstalling both machines once the router step had finished. A wrong setting may also make the conductor's web page unreachable, and a correction that is wrong too must not lock the technician out.

## Decision

- The conductor's Network page has **Network settings**: per machine the LAN card, address, gateway and DNS server, and for the plan the IP network and the WAN card. They are changed together and checked together.
- `internal/netconfig` is the only code that writes the systemd-networkd files, both in the installer and afterwards.
- **A change is on trial until it is confirmed.** The old files are saved in `/var/lib/emergencycompany/network-pending.json` and come back when the time is up. The time is measured since boot, so a changed clock does not matter, and a restart counts as the time being up. Every program that can change the settings also watches for this, so it works even if one of them has stopped.
- The technician confirms the conductor's own change by opening the page on the new address, within five minutes. The conductor confirms the hosts itself by reaching them on their new addresses, with the same mutual authentication as always.
- **A menu on the machine's own screen**, `ec-network` on the second console (Alt+F2, or Ctrl+Alt+F2 from the GUI), changes the same settings without the web page. The programs install its systemd unit themselves, since an update of an installed machine replaces programs and not units.
- The menu has no sign-in. It can only change the network, and whoever stands at the machine can already restart it from a USB stick. A sign-in code would be one more thing that is missing when nothing else works.
- The conductor recognizes a host by its **name** in the certificate and not by its address. Hosts announce their address on the company network every 15 seconds, and the conductor follows a host that was changed at its screen if it answers there with the right certificate.
- After a change, the steps that use the network run again. They are idempotent, and give the services their new addresses and certificates. The company description gets the new network at the same time; in the file itself `network.subnet` can still not be changed, since the machines have to move with it.
- The IP network cannot be changed once the Windows domain (Samba AD) has been created, since its domain controller cannot change address, while computers are in client management, or while the users' own devices are in the VPN, since their settings contain the old network. Cards and addresses within the network can always be changed.

- The company CA only allows addresses in the company network (name constraints). When the network changes, its certificate is issued again with the same key and name and the new network. Certificates for names stay valid, and those with an address are issued again. A computer that trusts the old CA certificate does not accept the new addresses, which is why the network is fixed once computers are in client management.
- The conductor waits for the Git server without holding up the environment repo, since the old address does not answer until the step has run again.

## Consequences

- Whoever has installed the company CA by hand, for example on the technician's own computer, has to fetch it again after a change of the IP network.
- When the IP network changes, the services are down while their steps run again, and the computers keep their old address until they renew it via DHCP.
- Without Microsoft 365 the plan creates the Windows domain, so there the IP network has to be corrected before that step. The step asks before it does it.
- The menu lets anyone at the machine take the environment off the network. That was already true of the power button and the cables.
- The WAN card still gets its address via DHCP. A static address, PPPoE and VLAN on the WAN side are not supported.
