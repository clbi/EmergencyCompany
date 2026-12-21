# 5. Built-in services run from the USB image without a registry

Status: decided

## Context

Our own services (DNS, DHCP, NTP, LDAP, firewall and others) must be able to start without internet, directly from what is on the USB stick. Container images in a registry require network access or a local registry.

## Decision

All our own services are built into one static Go binary, `ec-svc`, with one subcommand per service. The USB image has a minimal root directory, `/usr/lib/emergencycompany/rootfs`, with `ec-svc` and CA certificates. The host agent runs a service with `podman run --read-only --rootfs <root directory> /ec-svc <service>`.

- The configuration is sent by the conductor in the workload (`Workload.Files`), written by the host agent and mounted read-only at `/etc/ec`. The main file is `/etc/ec/config.json`.
- Persistent data (for example DHCP leases and the directory) lives in `/data` if the workload asks for it (`Workload.Data`).
- The services log to stderr; the host agent reads the container logs and sends them to socd (ADR 0009).

Off-the-shelf products like Mattermost and Samba AD run as ordinary container images. They come along on the USB stick as archives (image/avbilder.txt) and are loaded into Podman without internet (#18).

## Consequences

One binary to build, version and test, and the same version on the conductor and the host. Built-in services require Podman (Docker lacks `--rootfs`). The services are isolated by the container's namespaces but share a binary.
