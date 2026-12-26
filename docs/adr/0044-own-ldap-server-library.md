# 44. Our own library for the LDAP server

Status: decided (Claes asked for the library, 2026-12-26; the details are Claude's assumptions)

## Context

The directory answered LDAP with the library gldap. We used a small part of it, its latest version is from August 2024, and it started every request on a connection at once without a limit. Checking a password uses 19 MB on purpose, so that stolen hashes are expensive to guess. Together this meant that anyone on the network could send 7 kB, 300 sign-ins on one connection, and make the directory use 4.6 GB of memory. Connections that said nothing were also kept forever.

## Decision

- `internal/ldapserver` is our own library for the protocol: sign-in with a password, search and "who am I". Everything else is refused, since the directory is only changed through the conductor. What is in the directory stays in `internal/services/ldap`.
- The requests on a connection are answered one at a time, in order.
- What a stranger can use is limited:
  - A message is at most 16 kB before sign-in and 256 kB after. A longer one is refused before memory is set aside for it.
  - A message has to arrive, and an answer be taken, within 30 seconds. A stranger who is silent for as long is disconnected. A service that has signed in may be silent.
  - One address has at most 200 connections, counted over LDAP and LDAPS together. An IPv6 address counts as its /64. There is no limit for everyone together, since whoever filled it would shut everyone else out.
  - One password at a time is checked for each address, and as many as there are processor cores (at least two) in total.
- A name without a password is never a sign-in, and the library refuses it before the directory is asked.
- A control that the client marks as critical and that we do not support is refused, as the standard says. Paging is one of them; clients normally do not mark it as critical, and then get everything at once.
- **The client library go-ldap stays.** Our services and `ec-export` use it. It is maintained, and `ec-export` needs its Windows sign-in (Kerberos and NTLM) against others' Active Directory. It also tests our server as an implementation written by others.

## Consequences

- gldap and the logging library it needed, with what that brought, are gone from the dependencies.
- We have to find mistakes in the protocol ourselves. The tests use go-ldap, messages the way Windows writes them, malformed messages and a fuzz test (`go test -fuzz FuzzMessage ./internal/ldapserver`).
- Many sign-ins from one address wait for each other. That includes the sign-in service, which checks everyone's password from its own address: about 30 a second on an ordinary computer.
- StartTLS is not supported, and was not before. Use LDAPS on port 636.
