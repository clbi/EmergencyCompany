# 18. The computers' VPN is always up outside the office

Status: decided (Claes asked for all clients to always run with VPN; the details are Claude's assumptions)

## Context

The VPN from [ADR 0007](0007-fas3-tjanster-pa-routern.md) requires each user to create a device themselves at `https://vpn.<domain>` and import the file into WireGuard. Claes wants all clients to connect automatically so that they always run with VPN. The company's services (sign-in, chat, vault, file server, client management, socd) are reachable only from the inside, so a computer without VPN at home is also a computer that doesn't get updates, policies or hardening and doesn't send logs.

## Decision

### One tunnel per computer, not per user

- Each computer with the client agent (Windows, Mac, Linux) gets its own WireGuard tunnel. It starts when the computer starts, before sign-in, so it is up when the user signs in and regardless of who signs in. On Windows this means that the domain sign-in reaches Samba AD from home too.
- The agent creates the tunnel's key on the computer (`vpn.key` in the agent's directory). The private key never leaves the computer; the public key is sent at check-in.
- Client management adds the key to the VPN service via a new API (`PUT /v1/datorer/{id}` on `vpn.<domain>:7444`, mutual TLS with the conductor's CA, the same client certificate that client management already has towards the PKI). The computers don't show on any user's VPN page and don't count towards the per-user limit.
- Client management remembers each computer's settings. If the VPN service can't be reached it answers with what last applied, so that a computer outside the office never loses the tunnel it checks in through.
- The agent saves the settings (`vpn.json`), so that the tunnel comes up after a restart at home before the agent can check in.
- A blocked computer is removed from the VPN.
- Users' own devices (phones, private computers) are still added on the VPN page.

### Up everywhere except at the office

- On the office network, by cable or the company Wi-Fi (which is on the same network, with RADIUS), no tunnel is needed. It is then taken down, so that traffic at the office doesn't go out and back in through the router.
- The office is recognised by two things: the computer has an address in the office network, and client management answers on its LAN address (`<client management IP>:443`) with a certificate from the company CA for `klient.<domain>`. An address in the same network is thus not enough; a hotel or home network that happens to use the same network as the office gets a tunnel.
- The agent checks where the computer is every ten seconds and asks the office only when the computer's addresses change (and every ten minutes if it has an address in the office network but got no answer). The question is asked with the tunnel down, so that it doesn't go through the tunnel.
- The tunnel is split: only the tunnel's network and the office LAN go through it, and only the company's domain is resolved at the company's name server. Other traffic goes straight out, as before. The router's firewall doesn't let VPN traffic out to the internet.

### Per platform

- **Windows:** WireGuard for Windows (MSI, version in the `Makefile`) comes along on the USB stick and is handed out as a package by client management to computers that have VPN. The agent writes `ec-vpn.conf` in a directory only SYSTEM and administrators can read and installs a tunnel service (`wireguard.exe /installtunnelservice`), which starts with Windows and remains if the agent is stopped. At the office the service is removed.
- **Mac and Linux:** wireguard-go runs in the agent (`utun` on Mac, `ec-vpn` on Linux), and address and routes are set with `ifconfig`/`route` or `ip` respectively. Name resolution for the company's domain: `/etc/resolver/<domain>` on Mac, `resolvectl` on Linux with systemd-resolved. Without systemd-resolved no name server is set, and names are resolved as before.
- On Linux the tunnel's routes have metric 50, so that they take precedence over a local network with the same addresses.

### Other

- The VPN network becomes /22 in new installations (just over a thousand computers and devices); /24 wasn't enough when every computer takes an address.
- The **Datorer** (Computers) page in the conductor shows the tunnel's state per computer: up with address, at the office, or error.

## Consequences

- Client management's step now depends on the VPN step.
- The whole path on Linux (tunnel up outside the office, TCP through the tunnel to the router's LAN, down at the office) is tested in network namespaces. Windows and Mac have not been tried on real hardware.
- The user can't turn off the tunnel themselves; that is intended. Whoever wants VPN off for a computer blocks it or changes client management's settings.
- No full-tunnel VPN (all traffic through the office). That would require NAT for the VPN network out to the internet and the office connection carrying all traffic; it can be added as an option.
