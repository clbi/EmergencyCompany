# 9. socd receives the logs from all servers

Status: decided. Claes: socd is [clbi/ProxmoxSoc](https://github.com/clbi/ProxmoxSoc), and all servers and clients are to log there. The details below are assumptions made by Claude.

## Context

socd receives syslog over TLS with client certificates (port 6514), stores it in SQLite, runs rules and has a web interface with passkeys. It is a Go program of its own, and it requires a newer Go than the rest of the repo.

## Decision

- socd is built from a pinned version with `make socd` (Go 1.26 is fetched when needed) and lives as `/socd` in the services' root directory. `ec-svc socd` starts it with the configuration from the conductor, so it runs like the other built-in services (ADR 0005).
- socd gets its own address, `soc.<domain>`. It is the next in line after the services in ADR 0007 (.15). There it receives syslog over TLS on 6514, unencrypted syslog on UDP 514 for access points and switches, and has the web interface on 443.
- socd's server certificate comes from the company PKI, and socd only accepts client certificates from the company CA. The conductor gets a client certificate named `dirigent`, and each host one with its own name.
- The conductor sends its own logs and configures each paired host (`PUT /v1/logging` in the host agent's API).
- The host agent sends its own logs. It also reads the logs from all `ec-` containers (`podman logs`, including Mattermost and Postgres) and from the system journal, and forwards them. The services in `ec-svc` only write to stderr.
- Each container is a source of its own in socd: its entries are sent with the container's name without `ec-` as the host (`idp`) and the full name as the app (`ec-idp`). socd lists sources per host, so with the machine's name all containers were hidden under the host they run on (Claes, 2026-12-22). The machine is still in the event's source address, as the CN of the client certificate. The host agent also reports each running container every 30 minutes, so that a container that logs nothing is seen too. One that has stopped is shown as silent after an hour.
- Sign-in to the web interface goes through the identity service (OIDC), for members of `admins`. socd's own passkeys are off, so there is one passkey for everything and an account disabled in the directory cannot sign in (Claes, 2026-12-21; it was a separate password and passkey before).
- A fallback password is created by the conductor, for when the identity service is down. It is in the vault under `tjanster/socd-password`, which only `admins` can see. It used to be under `delat/`, visible to all staff; the socd step removes that entry.
- The logs are buffered on disk until socd answers, so nothing from the build is lost.

## Consequences

- A host paired after the socd step needs its own client certificate and `SetLogging`. The socd step does this for all hosts that exist. Phase 4 is to call the same thing when it adds hosts.
- Clients (Windows, Mac and Linux) are to log with the socd agent. That is connected when phase 4 deploys clients.
- The base rules for EmergencyCompany live in `internal/services/socd/rules/`. They are built into `ec-svc` and written to `/data/rules/emergencycompany/` at every start. Your own rules go next to them in `/data/rules/` and are left untouched. The rules alert on failed sign-ins (the sign-in service, LDAP, the conductor, socd, SSH, Wi-Fi), password spraying, copied passkeys, new administrators, denied access in the vault, new VPN devices, DHCP without addresses and services that don't start. `TestRulesWithRealSocd` tests them against a real socd.
- Changed group memberships in the directory are logged (`lagd till i grupp`, `borttagen ur grupp`), so that the rule for new administrators has something to go on.
- The demo `scripts/demo-fas3.py` shows that the conductor, the host agent and all containers end up in socd.
