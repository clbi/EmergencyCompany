# 32. The company's own email server and webmail

Status: decided, with the webmail replaced by [ADR 0046](0046-our-own-webmail.md) (Claes asked for local email that is ready from the start, with mailboxes and a simple webmail; the details are Claude's assumptions)

## Context

Email only came with Microsoft 365 ([ADR 0010](0010-m365-som-tillval.md)), and the conductor's own mail (phone profiles, [ADR 0025](0025-phone-profiles.md)) needed an account at some other SMTP server. Claes wants a choice in the plan to run the email locally, set up and ready when the plan is done, so that only DNS records remain (2026-12-22).

## Decision

### Choice

- The plan asks "Should the company have its own email server?" after the question about Microsoft 365. With Microsoft 365 the question is not asked, since a domain has one place for its email. The answer is `mail.choice` in `company.yaml`.
- The suggestion is No. Taking over the MX record of a company whose email still works would lose email.
- Changing the answer to No stops the containers. The mailboxes stay on the host.

### Parts

Two containers on a network of their own, on the router host:

- [Stalwart](https://stalw.art) (`mail`) is the mail server: SMTP, IMAP, DKIM, spam filter and storage in one program. The usual combination of Postfix, Dovecot and Rspamd would be three programs to configure and keep up to date. We do not write a mail server ourselves.
- `ec-svc mail` (`webmail`) is ours. It sets Stalwart up over its management API, answers the conductor, and is the webmail, with the company's sign-in (ADR 0046). Users never type a password there.

The images are on the USB stick like the others. The two are always placed on the router host, since port 25 on the internet address belongs there. They do not move to another host.

### Mailboxes

- Everyone in the directory has a mailbox at `username@domain`, and also receives on the address given for them on the Users page if it is in the domain. Nothing is created by hand. The mailbox of a disabled or removed user is no longer reachable.
- The mail server knows a mailbox by the account's number and name, for example `10007.anna@domain`, which nobody needs to know. The addresses above are aliases of it. Numbers are never used again ([ADR 0043](0043-accounts-are-told-apart-by-number.md)), so someone who gets the username or address of a person who has left starts with an empty mailbox, and the same goes for groups. The earlier mailbox stays on the mail server. Stalwart does not itself take the address from the earlier mailbox, so `ec-svc mail` does it each time it reads the directory. If a name is removed and used again within those two minutes, emails that arrive in between can end up in the earlier mailbox, where the new person does not see them.
- Every group is a shared mailbox at `group@domain`, which its members see in the webmail.
- `postmaster`, `abuse` and similar required addresses go to the group `admins`.
- `noreply@domain` is the account the conductor sends from. It cannot receive.
- Programs on computers and phones use IMAP (993) and SMTP (465) with the whole address as the username and the password from the directory.

### What is open

- From the internet only TCP 25 is reached. The webmail, IMAP and SMTP for sending work on the company network and over the VPN.
- The router drops everything from the internet side that is addressed directly to the company network, before Podman's port forwarding. Without it, a port published on a service address could be reached by someone on the provider's network.
- Containers on the router may not open connections to the internet. The mail server needs TCP 25 and 443 (MTA-STS), and the relay's port, so the firewall service got a list of ports for containers (`containerOut`).
- STARTTLS on port 25 uses a certificate from the company CA. Mail servers encrypt between themselves without checking the name, unless DANE or MTA-STS is published, which we do not.

### DNS and the way out

- The page **Email** shows the records to add at the DNS provider, with the values to copy: A and MX for `mail.<domain>`, SPF, DKIM and DMARC. It asks public DNS servers whether they are there and says what is wrong. The conductor does not change the public DNS itself, since every provider has its own API.
- The same records are in the company's own DNS, with the internal address.
- The DKIM key is a secret on the conductor and in its backup, so the record is still right after a rebuild.
- The page also tries port 25 outwards and looks up the reverse name (PTR) of the public address. Many internet providers block port 25 or give addresses that others refuse. **Send through another server** then sends everything through a relay with SMTP and a password.

### The conductor's own mail

With the local server the phone profiles are sent from `noreply@domain` with no settings.

## Consequences

- Email inside the company works at once. Email from others needs the A and MX records and TCP 25 to reach the router. Email to others should also have SPF, DKIM, DMARC and PTR.
- A new address has no reputation, so the first emails may end up in the recipients' spam folders. A relay avoids it.
- The mailboxes are in the nightly backup ([ADR 0014](0014-backup.md)). Email that arrives while the router is down waits at the sender's server, usually for several days.
- Old email is not brought in.
- Tried in network namespaces with `scripts/demo-mail.py`: a customer's email arrives, is answered in the webmail after a passkey sign-in, and the answer arrives signed. Not tried against real mail providers.
