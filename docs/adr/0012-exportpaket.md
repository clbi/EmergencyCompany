# 12. Export package from the existing environment

Status: decided (assumptions made by Claude, Claes has not been asked about the details)

## Context

Building the company from a blank slate is technically quick, but gathering which users and groups existed, which internal names programs use and what the network looked like takes a long time when the old environment is encrypted. Claes wants a program that takes this out in advance, for example users from Entra ID or AD, and DNS.

## Decision

- A command of its own, `ec-export`, in the same Go module. It is built for Windows, Linux and Mac (`make export`) since it is usually run on a Windows computer in the domain.
- Sources: Active Directory over LDAPS (Kerberos as the signed-in user on Windows, otherwise account and password), Entra ID via Microsoft Graph with a device code and Graph PowerShell's public client ID (as in [ADR 0010](0010-m365-som-tillval.md), but only `Directory.Read.All`), Windows DHCP via the `Export-DhcpServer` file, and DNS. AD-integrated zones are read directly from LDAP (the attribute `dnsRecord`) since zone transfer is often disabled in AD; other DNS servers are read with AXFR.
- The result is an **export package**: a zip file with one JSON file per kind of information, `anvandare.csv` in the format the GUI's CSV import already reads, and `rapport.txt` with a checklist of what must be gathered by hand. The manifest has suggestions for the plan's first questions (`company.name`, `company.domain`, `network.subnet`).
- The package can be encrypted with a passphrase: scrypt (N=2^15) and AES-256-GCM, in a simple format of its own (`.ecx`). No external encryption application is needed.
- The username becomes `sAMAccountName` (or `onPremisesSamAccountName`, otherwise the start of the UPN) in lower case and without diacritics, so that the same person gets the same name from AD and Entra ID and the entries can be merged. If that isn't possible, firstname.lastname is used as in the CSV import.
- Domain Admins (RID 512) becomes the group `admins`, which gives administrator rights in the new environment. Other built-in groups and accounts are marked `system` and are not imported.
- No secrets are exported: no password hashes, BitLocker keys, LAPS passwords or certificates. The old environment is regarded as compromised.

Without flags `ec-export` is a guide that also collects documents ([ADR 0028](0028-crisis-documents.md)).

## Consequences

- The conductor reads the package on the GUI's Export package page and saves it decrypted in the state directory. The suggestions are filled in when the plan's questions are shown (the technician confirms them). The new network is suggested so that it does **not** clash with the old one, since the old network may still be physically present. The users are imported with the ordinary CSV import on the Users page, with new passwords.
- The DNS step adds the package's records to the company zone, except AD's own records, addresses in private networks (they pointed to servers in the old network), CNAMEs to such names and names the conductor uses itself. Internal names that are not carried over are listed on the Export package page so that the technician can recreate them.
- The AD and Graph parts are tested against fake sources, not against a real domain or tenant. A first trial needs a human with a test domain.
- The package goes out of date; the routine is to run the export every month. Scheduling is left to the company (Windows Task Scheduler).
