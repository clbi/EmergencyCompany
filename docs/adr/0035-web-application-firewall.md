# 35. A web application firewall in front of the web services

Status: decided (Claes asked that all applications be protected behind SelfImprovingWAF and that it be controlled from socd, 2026-12-23; the details are Claude's assumptions)

## Context

The web services and the company's own apps ([ADR 0026](0026-own-apps.md)) were reached directly by everyone on the company network and the VPN. An infected computer could attack them, and nobody saw it. Claes has a web application firewall, SelfImprovingWAF, which stops known attacks with the OWASP Core Rule Set, learns what the apps look like and suggests rules. His log system socd already has a page that controls it.

## Decision

- SelfImprovingWAF runs as the service `waf` on an address of its own, `.25`, built from a pinned version like socd. It can be placed on any host ([ADR 0024](0024-services-on-several-hosts.md)) and is in the nightly backup, since it has what it has learned.
- Behind it are the sign-in service, chat, the vault, the intranet, the Git server, CCCP and every own app with a web address. The name in the company's DNS points to the firewall, which has a certificate for each name from the company CA and checks the certificate of the service behind.
- **Not behind it:** socd and the conductor, which are needed to control and repair it; the email server, the file server, the PKI and client management, whose names also carry other protocols or client certificates; and an own app with other `ports`, since its name has to lead to the host. The Apps page says so for each such app.
- **socd controls it.** The conductor gives socd a token for the admin API, over TLS with the company CA. What is stopped, the suggested rules, exceptions and blocked addresses are on socd's page for it. An alert about many stopped requests has the address, which can be blocked from the alert.
- `waf` in `company.yaml` has `mode` (`block`, `detect` or `off`) and `apps` with a mode for a single service or app. The Apps page edits the same. Everything blocks from the start except CCCP, whose reports from the computers contain commands and paths that look like attacks; there it only logs.
- `off` for everything takes the firewall away: the names go straight to the services again. `off` for one app lets its requests through without looking at them.
- **There is no way past it.** The host agents refuse connections to the web services' own addresses on port 443, except from the hosts, the conductor and the firewall (`ec_guard` in nftables, apart from the host's firewall). The proxy for the own apps answers only requests with a secret that the firewall adds.
- The conductor turns it on in this order: start it, see that the sign-in service answers through it, connect socd, point the names to it, and only then close the direct way. If it does not work the names stay where they were. Turning it off goes the other way.
- Passwords and free text (chat messages, the vault's fields, text in Git, ProWiki and TootitHR) are not searched for attacks, since anything may be written there. Files are not searched where the services take them in. `cmd/dirigent/waf.go` has the lists. Other exceptions are made in socd.
- The firewall keeps no example values from the sign-in service, the chat and the vault in what it learns.
- Its log goes to socd the same way as the other containers'. Ordinary requests are left out; what was stopped, errors and sign-ins are kept, with the visitor's address.
- The nightly job that brings in our other projects ([ADR 0033](0033-choosing-when-to-update.md)) includes it.

## Consequences

- If the firewall is down, the services behind it cannot be reached by name. The conductor and socd still can: turn it off on the Apps page, or run the step again. The conductor's code sign-in does not need the sign-in service.
- Computers remember a DNS answer for up to five minutes, so when it is turned on or off some connections are refused for a few minutes.
- The services' own logs have the firewall's address instead of the visitor's. The visitor's is in the firewall's log.
- Containers on the hosts can reach the services past it. They are trusted as before.
- The other way round, a legitimate request can be stopped. The page the visitor gets has a reference that finds it in socd.
- An app from another vendor may send free text that looks like an attack. Set the app to `detect` for the first days, or make the exception in socd.
- An environment from before this decision gets the firewall when the step is run on the Plan page. The conductor adds the address to the router first.
