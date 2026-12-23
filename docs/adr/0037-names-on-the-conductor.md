# 37. The conductor's own machine finds the company's names

Status: decided (Claes reported that no site could be reached although the Network page was green; the solution is Claude's assumption)

## Context

The GUI on the machine's own screen links to the company's services by name. With the conductor and host on the same machine (ADR 0023) the DNS servers come from the internet provider via the WAN card. They do not know the company's names, so every link gave `DNS_PROBE_FINISHED_NXDOMAIN`. The Network page was green, since it tried the services on their addresses.

## Decision

- The conductor answers DNS on `127.0.0.55`, only for the company's domain, and passes the questions on to the company's DNS on the router. The domain and the network are read for each question, so a changed network needs nothing more.
- systemd-resolved sends the company's domain there, through `/etc/systemd/resolved.conf.d/ec-company.conf`. All other names go the same way as before, so the internet works also when the company's DNS does not.
- It is set up when the DNS step has run, and when the conductor starts, so that installed machines get it with an update.
- The Network page checks that the names of the services are in the company's DNS with the right address, that the company's DNS finds names on the internet, and that the conductor's own machine finds the company's names.

## Alternatives

- **The router's address straight in systemd-resolved.** It would then be among the machine's DNS servers, which the host agent reports as the internet provider's. The company's DNS would ask itself, and containers would keep the old address after a change of the network.
- **`/etc/hosts`.** Podman copies it into the containers, where it gets out of date.

## Consequences

- The names stop working on the machine's own screen while the conductor is stopped, but so does the GUI.
