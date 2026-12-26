# 41. Our own chat instead of Mattermost

Status: decided (Claes asked what was worth building ourselves and approved the plan for the chat; the details are Claude's assumptions)

## Context

The chat was Mattermost Team Edition 10.11 with a Postgres of its own. Version 11 removed the GitLab sign-in, which was the only way for the free edition to use the company's sign-in service, and 10.11 no longer gets security fixes. The company also needed little of what it has, and it brought two containers, a program on every computer and a first administrator who had to hurry to sign in.

## Decision

- **A service in `ec-svc`, `chat`,** at `https://chatt.<domain>`, like the intranet and the vault. It is one container on the host's network and stores everything in an SQLite database in its `/data`, so the nightly backup of a paused directory is enough (ADR 0014). Postgres is only left for the CCCP server.
- **People and groups come from the directory,** read every other minute with an LDAP account of its own. Each group has a channel. People can also make open and closed channels and write directly to each other. Someone who is disabled is signed out within two minutes. A new group with the name of a deleted one gets a new channel, not the old one with its history.
- **Sign-in is OIDC** through the sign-in service, like all other apps. Members of `admins` are administrators, but do not see closed channels or direct messages they are not in. The sign-in service's GitLab interface is gone.
- **It is a web page,** also on phones, where it can be added to the home screen. There is no program to install. Messages arrive over an open stream (Server-Sent Events), which passes the web application firewall.
- **The web application firewall leaves out the fields people write in** (`text`, `name`, `topic`), since a message about SQL looks like an attack. Everything else is inspected.
- **Nothing is migrated.** Nobody ran the system yet (Claes, 2026-12-26).

Notifications to phones go through the browser makers' push services. The chat runs on the host's network, which the router lets out, so the firewall needs no opening for it.

## Alternatives

- **Stay on Mattermost 10.11.** No security fixes.
- **Mattermost 11 with passwords.** A second password for everyone, against one passkey for everything.
- **Another product** (Matrix, Zulip, Rocket.Chat). Each brings a database, more memory and its own way of handling users, and ties us to its licence choices in the same way.

## Consequences

- We fix the bugs and security holes ourselves. The chat is reviewed by someone who did not build it before it is used.
- No video calls, threads or integrations. Microsoft 365 has Teams for the companies that choose it.
- The chat is one process and one database file. That is enough for the companies this is made for, up to a few hundred people.
