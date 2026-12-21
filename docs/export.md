# Export from the existing environment

EmergencyCompany rebuilds the company from a blank slate. It goes much faster if you have, in advance and while the environment is still healthy, taken out what takes longest to gather after an attack: who works there, which groups they belong to, which names and addresses exist in the network. That is what `ec-export` does. The result is an **export package** that the conductor loads (see [ADR 0012](adr/0012-exportpaket.md)).

## The guide

Start the program without flags (on Windows: double-click it) and a guide opens in the web browser. It leads through four steps: open last month's package if there is one, read users and network, add documents, and save. A fifth step sets up [automatic collection](#automatic-collection). The page only exists on the computer itself, and nothing leaves it unless you turn that on.

The documents step asks for what is good to have in a crisis: crisis plan, contact list, insurance policy, how to work without IT, who must be told, prepared messages, business systems and licences, backups, internet provider and domain names, network, printers, contracts, premises, and anything else. Add files, or write the document in the guide; several kinds have a template to fill in. For each document you choose whether all staff should be able to read it. Nothing is chosen from the start.

When the conductor loads the package, the documents end up under *Crisis documents* on the Export package page, and the ones chosen for all staff are published on the intranet once it is running (see [ADR 0028](adr/0028-crisis-documents.md)). A document may be up to 50 MB, and all of them together up to 150 MB.

Don't add passwords to the documents. Keep them in a sealed envelope or in a password manager that can be reached from outside.

## What is needed and why

| Information | Source | Used for |
|---|---|---|
| Users: name, username, email, aliases, title, department, phone, manager, active or not | AD, Entra ID | The directory (CSV import), M365 sync |
| Groups and memberships (nested groups resolved) | AD, Entra ID | The directory, Teams per group, permissions |
| Domain Admins | AD | Becomes the group `admins` in the new directory |
| The company's name, email domain, M365 tenant | Entra ID, AD | Suggestions for the plan's first questions |
| Computers and servers with operating system | AD, Entra ID | How many Windows clients to install, which servers existed |
| DNS zones with records (A, AAAA, CNAME, MX, TXT, SRV, NS, PTR) | AD-integrated DNS, or zone transfer | Internal names that programs and users are used to |
| DHCP ranges, options and fixed addresses | Windows DHCP | Suggestions for the network, printers and other fixed addresses |
| Domains and licences in M365 | Entra ID | Which domains are verified and which licences exist |

What is deliberately **not** included:

- Passwords and password hashes. Users get new passwords and passkeys; the old environment must be regarded as compromised.
- BitLocker keys, LAPS passwords, certificates and private keys.
- Group policies (GPO). The new client management has its own policies.
- Data (files, email, databases). That is the backup's job.

What cannot be taken out automatically is listed as a checklist at the end of the package's `rapport.txt`: sign-in to the domain registrar, the internet provider's details, firewall rules, Wi-Fi, line-of-business systems with licences, printers, where the backups are, and a contact list.

## Running ec-export

Download `ec-export-windows-amd64.exe` (or the equivalent for Linux or Mac) from the [latest release](https://github.com/clbi/EmergencyCompany/releases/latest), or build it with `make export`. The program changes nothing in the sources and only needs read permissions.

On a domain-joined Windows computer, signed in as an ordinary domain user (Kerberos, no password needed):

```powershell
.\ec-export-windows-amd64.exe -ad -dhcp-server dhcp01 -entra -encrypt
```

From another computer, with a domain account:

```sh
ec-export -ad -ad-server dc01.corp.exempel.se -ad-user anna@corp.exempel.se -encrypt
```

The flags in brief (`ec-export -h` shows them all):

- `-ad`: Active Directory over LDAPS (port 636). The domain controller is looked up in DNS if `-ad-server` is not given. `-ad-tls starttls` if LDAPS is not enabled; `-ad-insecure-cert` if the domain controller's certificate is not trusted on the computer.
- `-entra`: Entra ID and M365 via Microsoft Graph. The program shows a code that is entered at microsoft.com/devicelogin; sign in with an account that may read the directory (the Global Reader role is enough). `-entra-tenant foretaget.onmicrosoft.com` if the account exists in several tenants.
- `-dhcp-server name`: runs `Export-DhcpServer` against the server (Windows only, requires the DHCP tools in RSAT). Otherwise you run `Export-DhcpServer -File dhcp.xml` on the DHCP server and give `-dhcp-xml dhcp.xml`.
- `-dns-axfr zone@server`: zone transfer from a DNS server outside AD, for example BIND. Can be given several times.
- `-previous file`: brings along the documents, and what is not read this time, from an earlier package. Use it in scheduled runs, otherwise the documents from the guide are missing in the new package. Users are only taken from the earlier package if neither AD nor Entra ID is read, so that people who have left do not come back.
- `-guide`: starts the guide even when there are other flags. `-no-browser` only shows the address.
- `-encrypt`: encrypts the package (AES-256-GCM with a key from scrypt). The passphrase is asked for, or read from `EC_EXPORT_PASSPHRASE` when run as a scheduled task. The AD password can likewise be given in `EC_AD_PASSWORD`.

## Automatic collection

Step 5 in the guide, **Automatic**, makes the computer collect every day by itself (see [ADR 0029](adr/0029-scheduled-collection.md)). Start `ec-export` as an administrator for it: right-click and *Run as administrator* on Windows, `sudo` on Linux and Mac. Choose a computer that is always on.

The computer keeps no passphrase. It can make packages but not open them, so whoever takes it over gets nothing from the packages. Write the passphrase down and keep it apart from them: without it nobody can open them.

What each source needs, since nobody is there to sign in:

- **Active Directory**: on a domain-joined Windows computer nothing, the computer's own account is used. Otherwise an ordinary account that may read the directory.
- **Microsoft 365 / Entra ID**: an app registration with the application permission `Directory.Read.All`, admin consent and a client secret. Make a note of when the secret expires.
- **Windows DHCP**: the DHCP tools in RSAT, and the computer's account in the group *DHCP Users* on the DHCP server.
- **Documents**: the ones in step 3. Save the Automatic step again when you have changed them.

Where the packages go. Choose at least one place an attacker in the company's network cannot reach:

| Target | How it works |
|---|---|
| USB stick | Every EmergencyCompany stick that is plugged in gets the package and keeps the latest two. Have two sticks and swap them, so that one is always unplugged. The conductor finds the packages on the stick it is installed from. |
| S3 | A bucket at any provider, in an account that has nothing to do with the company's other sign-ins. Give the key only `s3:PutObject`, turn on Object Lock, and let a lifecycle rule remove old packages. |
| A running EmergencyCompany | The receiver is installed with it and is on from the start. Copy the code from the conductor's **Export package** page and paste it into the guide. The router then takes in packages on TCP 7446 from the internet, one way only. If the router is behind another firewall, forward the port there. |
| Folder | For example a share, or the sending side of a data diode. Keeps the latest five. |

The first run starts right away, and the step shows how the latest one went for each source and target. If a source cannot be read, the package gets what it gave the last time and a warning. **Turn off and remove from this computer** removes the schedule and everything that was saved.

Open a package now and then to see that the passphrase is right: load it in step 1 of the guide.

## The package

A zip file (or `.ecx` if it is encrypted) with:

- `manifest.json`: version, sources, suggestions for the conductor's questions and warnings
- `anvandare.csv`: active people in the format the GUI's Users page loads, with groups
- `anvandare.json`, `grupper.json`, `datorer.json`, `dns.json`, `dhcp.json`, `m365-domaner.json`, `m365-licenser.json`: everything that was exported
- `documents.json` and the folder `documents`: the crisis documents, as ordinary files that can be opened without the conductor
- `rapport.txt`: summary and a checklist to print

Built-in accounts (krbtgt, Administrator, service accounts with SPNs, guests) and built-in groups (Domain Users, Account Operators ...) are included in the JSON files but marked `system` and left out of the CSV file. AD's own DNS records (`_msdcs`, `_ldap._tcp`, the domain controllers' addresses) are marked `ad`.

## Routine

Turn on automatic collection, or run the export once a month and when many people have joined or left, with the guide or as a scheduled task with `-previous`. Go through the documents at least once a year. Keep the package and the passphrase apart and offline, preferably together with the USB stick. The package contains personal data about all employees.

## Loading the package in the conductor

On the GUI's **Exportpaket** (Export package) page the technician chooses the file and enters the passphrase if the package is encrypted. Packages from the automatic collection, on the USB stick the conductor was installed from or in the receiver, are listed there. **Load and start** with the passphrase also creates the accounts, see [ADR 0029](adr/0029-scheduled-collection.md). Do this before the plan's first questions are answered:

- The company's name and domain are filled in as suggestions. The new network is suggested so that it does not clash with the old one.
- On the **Users** page there is the button *Get the users from the export package*, which shows the same preview as a CSV file. Everyone gets new passwords.
- The DNS step adds the company's external records (MX, SPF, CNAMEs to cloud services, public addresses). Internal names that pointed to the old network are shown on the Export package page and must be recreated by hand.
- The page also shows DHCP reservations (often printers), computers per operating system, old servers and the checklist of what is gathered by hand.
