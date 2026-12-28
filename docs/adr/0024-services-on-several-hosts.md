# 24. Services can be placed on any host

Status: decided

## Context

ADR 0006 puts all services on the first paired host, the router. Later hosts could only run Windows VMs. `company.yaml` (ADR 0022) already had a list `hosts[].services`, but nothing read it. The code review on 2026-12-21 found this gap (issue #175), and Claes chose a full move of services between hosts, with the data moved through the backup.

## Decision

- `hosts[].services` places a service on a host. The services that can be placed are `pki`, `idp`, `valv`, `chatt`, `socd`, `cccp`, `filserver`, `sambaad`, `klienthantering`, `windeploy`, `intranet` and `waf` (the plan step's ID). A service listed under no host runs on the router.
- The router's own services stay on the router: the firewall, DNS, NTP, DHCP, the directory, RADIUS and the VPN (they listen on the router's address or need the WAN card). So does the backup store, which is tied to the backup disks.
- A service is listed under one host at most; the file is rejected otherwise.
- The diff gives a change `plats.<service>` for each service that moves. The service's step reads `plats.<service>` and the router step reads `plats`, so a move reruns only them, in dependency order.
- A service keeps its own address (`.10`–`.22`) when it moves, so DNS and the clients need no change. The router's firewall service keeps the addresses of the services on the router and takes the others off its LAN card. On every other host the service `addresses` (workload `addresses`) keeps the addresses of the services placed there, on the card with the host's own address, and takes off the others. The other hosts let go of an address before the router takes it.
- When a step deploys a workload that last ran on another host, the conductor
  1. backs the workload up on the old host (the same restic backup as at night),
  2. removes it there; its `/data` stays,
  3. restores the backup on the new host (files before the start, a database after it) and starts it.
  If the old host does not answer, nothing is moved and the step fails with the reason: the service keeps running where it is.
- Where each workload runs is recorded in `placements.json` in the conductor's state. The export writes it back to `hosts[].services`.
- The data a moved service left behind is deleted after 30 days, after the nightly backup (`DELETE /v1/workloads/{name}/data` on the host agent, which refuses while the workload exists). If the service moves back within 30 days, that data is in use again and is not deleted. The backup keeps the data as usual.

## Consequences

- The Windows and Ubuntu media are prepared on the host that runs `windeploy`, and the VM step fetches it there.
- A move needs the backup store, since the data goes through it. A service without data in the backup (`windeploy`) starts empty on the new host.
- Moving Samba AD restores the domain on the new host; as for a full restore, computers that changed their password after the backup have to be joined again.
- Hosts that are switched off cannot give up their services. To replace a broken host, restore the whole company from the backup (ADR 0014).
- The deviation check for the router's network expects only the addresses of the services that run on the router, and reports an address that belongs to another host.
