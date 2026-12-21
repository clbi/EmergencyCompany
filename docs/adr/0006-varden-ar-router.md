# 6. The first host is the router between the company network and the internet

Status: decided

## Context

In phase 2 the new network needs a router with firewall, DNS, DHCP, NTP and a directory. The infected network must not be used. We want to manage with as few machines as possible, and the conductor must be able to reach the host before the new network has DHCP.

## Decision

- The first paired host becomes the router. It needs two network cards: one towards the company's new network (LAN) and one towards the internet (WAN).
- The host is installed with its static address (for example 10.20.0.2/24) on the LAN card, which is bridged to `br0`. The conductor sits on the same network and pairs the host there. The other cards get their address via DHCP, so the WAN card gets its address from the internet provider. The installer asks which card is LAN when there are several.
- The host agent announces itself on each card's own broadcast address, since 255.255.255.255 only goes out on the card with the default route (WAN).
- The plan asks which card is LAN and WAN (with suggestions based on where the conductor reaches the host and where the default route goes), and then starts firewall, DNS, NTP, LDAP and DHCP on the host with the host's networking.
- The router gets the network's first address (10.20.0.1) as an extra address on the LAN card. The firewall service sets it and checks it regularly, since systemd-networkd can remove addresses it didn't set itself. DNS, NTP and DHCP listen on that address, so they don't clash with systemd-resolved on 127.0.0.53.
- The firewall only controls the boundary towards WAN. Traffic between LAN, containers and VMs is left untouched.
- DNS queries about the internet are forwarded to the host's own DNS servers (from the internet provider), otherwise to Quad9 and Cloudflare.

## Consequences

- A host with only one network card cannot become the router; the plan says so clearly. A USB network adapter is enough.
- WAN with a static address is not supported yet.
- The directory's admin API is reached on the host's LAN address (port 7389) with the conductor's client certificate.
- The demo `scripts/demo-fas2.py` shows the whole chain in network namespaces: the client gets an address via DHCP, resolves names, reaches the internet and signs in against LDAP, while traffic from the internet is stopped.

Addendum: the services that are not the router's own can be placed on other hosts in `foretaget.yaml`, see [ADR 0024](0024-services-on-several-hosts.md).
