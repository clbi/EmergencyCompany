# 7. Phase 3's services get their own addresses on the router

Status: decided (assumptions made by Claude, Claes has not been asked)

## Context

Phase 3 adds the company's PKI, the sign-in service with passkeys, the secrets vault, Wi-Fi sign-in (RADIUS), VPN and chat. Several of them are web services that want port 443, and they all run on the router host from ADR 0006.

## Decision

- Each web service gets its own address on the LAN bridge: id .10, chatt .11, valv .12, vpn .13 and pki .14. The firewall service sets the addresses (like the router address .1) and DNS points the names there. RADIUS and WireGuard are on the router address.
- The company CA is created by the PKI service. The conductor fetches `/ca.crt` the first time (trust on first use), checks that the service's certificate is issued by it and that the CA is constrained to the company's domain, and saves it. After that all internal certificates are signed via `/v1/sign` with the conductor's client certificate.
- The conductor creates all secrets, saves them in `hemligheter.json` (0600) and puts a copy in the vault under `tjanster/`. The RADIUS secret for the access points is put under `delat/` so that the staff can see it.
- The chat was Mattermost, which signed in via a GitLab interface in the sign-in service. Our own chat has replaced it, and the interface is gone ([ADR 0041](0041-our-own-chat.md)).
- The conductor's own GUI stays on HTTP with the sign-in code from the screen; sign-in via the sign-in service is added as an alternative once it is up. The company CA can be downloaded without signing in at `/foretags-ca.crt`.

## Consequences

- The network needs .10–.14 free, which holds since DHCP hands out .100–.249.
- The demo `scripts/demo-fas3.py` runs the whole plan in network namespaces and shows passkey sign-in in the chat, Wi-Fi with EAP-TTLS and VPN from the internet.
