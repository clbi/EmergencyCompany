# 1. Our own services as small Go containers

Status: decided

## Context

The company is rebuilt from a blank slate and everything must fit on a USB stick and work without internet during the build. Off-the-shelf products (Windows Server, Keycloak and others) are large, require licences or have many moving parts.

## Decision

The core services are built in-house in Go as small, statically linked containers: DNS, DHCP, LDAP, NTP, firewall and router, PKI, identity service with passkeys, RADIUS, secrets vault, VPN and client management. The whole project is a Go monorepo.

Exceptions where off-the-shelf software is used: Mattermost and its PostgreSQL (chat), Samba AD (Windows join without Entra ID), socd (a separate project of our own), M365, and later restic and rest-server (backup, ADR 0014), and the CCCP server with PostgreSQL (ADR 0017). The Git server was Forgejo until ADR 0045.

## Consequences

We own all the code and can keep the image small and offline-capable. It requires careful testing of protocols (DNS, DHCP, LDAP, RADIUS, Kerberos-adjacent parts) that would otherwise have been ready-made.
