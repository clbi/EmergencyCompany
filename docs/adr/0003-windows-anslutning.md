# 3. Windows join to Entra ID or Samba AD

Status: decided

## Context

Windows cannot be domain-joined against a plain LDAP directory. That requires Active Directory (Kerberos, SMB, group policy) or Entra ID.

## Decision

The technician chooses per installation how Windows machines are joined:

- **Entra ID**, when M365 is chosen.
- **Samba AD**, which is deployed as a container on a host and gets its users from the directory.

## Consequences

Two paths to test in phase 4. The directory remains the source of truth for users, and is synced to Samba AD or Entra ID.
