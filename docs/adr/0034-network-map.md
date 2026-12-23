# 34. A network map with addresses and reachability

Status: decided (Claes asked for a network diagram that shows which IP address the different parts have and whether they can be reached; the details are Claude's assumptions)

## Context

The addresses follow from the network the technician chose (the router .1, the services from .10), and which host a service runs on follows from the company description. Nothing in the GUI showed them together. The Computers page says whether a container runs, but not whether the service answers on its address, which is what matters after a wrong network setting, a missing cable or a moved service.

## Decision

- The conductor has a page **Network** with a map: the internet, the router with its address on both sides, the company network, and on it the conductor, the hosts with their services and own apps, hosts that are not paired, and the computers in client management.
- The conductor makes the map when the page asks for it (`GET /api/network/map`) and saves nothing, since addresses can be changed. The page asks every 15 seconds, but not from a hidden tab.
- A part is *reached* when the host says that its workloads run **and** the service answers the conductor on its address: a TLS handshake checked against the company CA, a DNS or NTP question, a page from an own app through its proxy, or a TCP connection. A certificate that is not accepted is a warning.
- A service that answers on its address is still not reached if the company's DNS lacks its name or sends it to the wrong address, since people only use the names. The conductor's own machine is also tried, see [ADR 0037](0037-names-on-the-conductor.md).
- The TLS handshake is completed and closed in order, so that the services do not log an error for each attempt.
- DHCP, RADIUS and the receiver for collected packages are not tried over the network; the map says that they run according to the host. The computers are not tried either, only when they last checked in.
- A service that is on no host is shown as missing only when its step has deployed it. What the company has not chosen is left out.
- What is wrong is listed above the map with the internet, the router and the hosts first, since they explain the rest.
- New built-in services are added to `shownServices` in `cmd/dirigent/networkmap.go`. A workload that is not there is still shown under its own name, without an address.

## Consequences

- The map shows the network as seen from the conductor. A broken cable to a computer does not show, and when the conductor is on the same machine as the router the attempts never leave that machine.
- It is not monitoring: nothing is tried when nobody looks, and nothing is alerted. That is socd's task.
- While the page is open, the conductor contacts the same public addresses as the internet test (Quad9, Cloudflare and Google) every 15 seconds.
