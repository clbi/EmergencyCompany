# 26. An intranet with a contact list from the directory

Status: decided (Claes asked for a contact list and a guide to the services that all users can reach; the details are Claude's assumptions)

## Context

After the rebuild the staff have new addresses, new ways to sign in and no address book. The conductor's pages are for technicians, and `http://klient.<domain>` only helps with the certificate.

## Decision

- A service of our own, `intranet`, at `https://intranet.<domain>` (`.23`). It explains in plain words how to use the account, the chat, Microsoft 365 (if chosen), the files, the vault, the VPN, the Wi-Fi and one's own devices, and links to each. It leaves out what only administrators use.
- Below the same address is the contact list: everyone in the directory who is not disabled, with role, phone number, email and chat name. It is read from the directory over LDAPS with a service account of its own, so it is always the same as the directory.
- Users get two new fields, `phone` and `title` (shown as *Role*), in the directory, on the Users page, in the CSV import and in `foretaget.yaml`. `ec-export` brings them along from AD and Entra ID; the mobile number goes before the desk phone.
- Everyone in the directory may sign in, and nobody else can see the list, since it is personal data. It can be printed, for when the network is down.
- Mattermost has no address for a chat with a person without the team's name, and a person creates the team. An administrator therefore enters the team's name on the page once. Until then the list shows the chat names without links.

## Consequences

- Users cannot change their own details. An administrator does it on the Users page.
- The list needs the directory and the sign-in service to be up. The printed copy is the fallback.
- A person can only be written to in the chat after signing in there once.
