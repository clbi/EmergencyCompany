# 31. Testing the internet connection

Status: decided (Claes asked for a way to test the internet connection and get help with troubleshooting; the details are Claude's assumptions)

## Context

Almost everything after the router step needs the internet: container images, updates, Windows and Microsoft 365. When it did not work it showed late and indirectly, as a step that failed or computers without web pages, and the technician has no shell on the host to look closer. The causes are few and well known: the cable in the wrong socket, no address from the provider, a provider that remembers the old router, a sign-in page, or DNS servers that belong to the previous provider.

## Decision

- The conductor has a page **Internet** that tests the connection when the technician asks for it. It changes nothing.
- The test runs **on the router host**, in the host agent (`internal/nettest`, `POST /v1/internet-test`), since that is where the internet cable is. It works as soon as the host is paired, before the WAN question is answered, and for any card except the one to the company network.
- The checks go from the cable and outwards: card and cable, address, the provider's router (ARP, since many do not answer ping), public addresses without DNS, DNS, web pages over HTTP with known contents, HTTPS with certificates, and the clock. Without a cable, an address or a gateway the rest is not tested. The first check that fails is where to start, and each has a list of what to try, the most likely first.
- The connections are bound to the card that is tested, so that another way out does not hide the fault.
- When the router step is done the conductor also tests the way **through** the router and the company's DNS, which is what the computers use. If the company's DNS is the only thing that fails, it probably asks the previous provider's servers, and a button runs the DNS step again.

## Consequences

- The test contacts Quad9, Cloudflare, Google, Microsoft, GitHub and Docker Hub. It sends nothing about the company.
- Only IPv4 is tested, as in the rest of the router.
- On a machine that is both conductor and host the way through the router cannot be tested from the conductor; the page says to try with a computer.
- A host agent from before this version cannot run the test; the page says so until it is updated.
- A static address, PPPoE or VLAN towards the provider is still not supported. The help says to put a router in between.
