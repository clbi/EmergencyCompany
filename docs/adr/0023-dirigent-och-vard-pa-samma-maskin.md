# 23. Conductor and host on the same machine

Status: decided

## Context

ADR 0002 splits the installation into two roles on two machines: the conductor shows the GUI and builds the environment, and the host runs the services and becomes the router (ADR 0006). A small company often has only one server to set up, and the technician doesn't want to carry an extra computer just for the GUI. Claes (2026-12-21) asked for a choice to run the conductor and the host on the same machine.

## Decision

- The installer gets a third role, **Dirigent och värd på samma maskin** (conductor and host on the same machine). The role file `/etc/emergencycompany/roll` then contains `dirigent-och-vard`.
- The machine is installed like a host: the LAN card is bridged to `br0`, the suggested address is `10.20.0.2/24` without a gateway, and the other cards (WAN) get DHCP. `ec-dirigent`, `ec-vardagent` and the kiosk (the GUI on the machine's own screen) are all enabled.
- **Pairing happens by itself.** The host agent writes the pairing code to `/run/emergencycompany/parningskod` (readable only by root) instead of showing it on the screen. The conductor reads the code, pairs over `127.0.0.1` and registers the host with the machine's address in the company network (the address from the installation, otherwise the first one on `br0`). The pairing is the same as between two machines (HMAC with the code, mTLS afterwards), so the host agent's API is protected as before. The step that pairs a host asks nothing.
- **One firewall.** The conductor's own firewall (`ec-brandvagg`, ADR 0016) is not enabled: two nftables tables with policy drop would stop both the services and the routing. The host's firewall (`hostfw`) instead lets in the GUI (TCP 8080) and other hosts' pairing announcements (UDP 7445), but only from `br0`, that is the company network. From the internet the router's firewall stops everything as usual.
- **The maintenance window** (ADR 0021): the host on the same machine is updated like other hosts (programs, kernel, service restarts) but is not restarted on its own. The conductor restarts the whole machine last, after waiting for a running backup. The programs are installed once, by the host agent; the conductor only restarts with them.
- **Nothing twice.** The system log is sent to socd by the host agent, and the machine is audited with CCCP by the host agent. The conductor does not do the same again.
- The plan's network check counts the machine's installed address as the conductor's, not the router's (.1) or the services' addresses that the host adds to the same card.
- `ec-start-klar` (which accepts a new kernel) waits for both services to run.
- The test of the whole restore runs every night both with two machines and with `--samma-maskin`.

## Consequences

- A company with a single server manages with one machine. It needs the conductor's and the host's requirements together, and two network cards.
- The conductor can no longer be turned off or taken away without the services going down (ADR 0002). Anyone who wants that installs two machines as before.
- The GUI runs on the router. It still runs over HTTP and is only reachable from the company network.
- More hosts can be paired as usual on the Datorer (Computers) page, with the code from their screen.
- Moving an existing environment from two machines to one (or the other way) is not supported; it requires a reinstall and a restore from backup.
