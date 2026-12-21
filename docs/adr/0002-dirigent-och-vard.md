# 2. Conductor and host from the same USB image

Status: decided

## Context

The machine booted from the USB stick should guide the technician and build the environment, but not itself be the company's server.

## Decision

The same image is installed in one of two roles, chosen at installation:

- **Conductor** (_dirigent_): runs the web GUI and the plan engine. Runs no company services.
- **Host** (_värd_): runs the host agent, which starts service containers and VMs on behalf of the conductor.

The conductor and the host agent speak HTTP with JSON over mutual TLS (TLS 1.3). The conductor is the certificate authority and issues the certificates when a host is paired.

We chose HTTP/JSON over gRPC to avoid code generation and extra dependencies; the API is small and streaming is solved with server-sent events if needed. Containers run with Podman (Docker works too, same command line) and VMs with libvirt.

## Consequences

One image to build and test. The conductor can be turned off or taken away when the build is done without affecting the services.

Addendum: both roles can also run on the same machine, see [ADR 0023](0023-dirigent-och-vard-pa-samma-maskin.md).
