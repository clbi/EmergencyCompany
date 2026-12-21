# 26. The company's own apps

Status: decided

## Context

The conductor could only deploy the services built into it. Claes wants to deploy any container, for example one built on GitHub (2026-12-21), and approved the design below. `foretaget.yaml` (ADR 0022) already describes the rest of the environment, so the apps belong there too.

## Decision

- `apps` in `foretaget.yaml` lists the apps: `name`, `image`, `port`, `ports`, `data`, `owner`, `env`, `secrets`, `args` and `host`. The Apps page in the GUI edits the same list; every change is a commit. The image must name its registry, so that nobody has to guess where it comes from.
- Only finished images are deployed. Building from source is left to GitHub Actions or the like.
- The plan step `apps` ("Own apps") deploys them. It and the DNS step read `apps`, so a change reruns only those two. One app that fails does not stop the others. An app that is no longer in the file is removed; if the file cannot be read, nothing is removed.
- An app runs as the workload `app-<name>` on the podman network `apps`, apart from the built-in services. Apps on the same host reach each other by name.
- An app with `port` gets `https://<name>.<domain>`. The service `appproxy` runs on each host that has such apps, listens on the host's own address on port 443, and has one certificate per app from the company CA. DNS points the name at the host. No new service addresses are needed. Names and ports the environment uses itself are refused.
- `ports` publishes other ports on the host's address in the company network. Nothing is opened towards the internet; from outside, the apps are reached through the VPN.
- `secrets` maps variables to names of secrets. The values, and the sign-ins to registries for private images, are kept in the conductor's secret store under the prefixes `app.` and `registry.`. An app can therefore never be given one of the conductor's own secrets. The API never gives the values out.
- Host network, extra capabilities, devices and mounts of the host's directories cannot be chosen. An app that needs them needs a decision and code.
- Each app gets the company CA in `/etc/ec/ca.crt` and the names of the company's services.
- `data` is one directory. It is included in the nightly backup (the container is paused while it is read), restored with the whole company, and moved through the backup when the app changes host (ADR 0024). The data of a removed app is deleted after 30 days.
- Images are updated like the services' (ADR 0021): pulled every night, restarted in the maintenance window. "Update now" on the Apps page does both at once.

## Consequences

- Whoever may change the environment repo may run any program in the company network. That was already true of the services' settings, but the review of a pull request should look at the image and where it comes from.
- The images are not on the USB stick. A rebuild needs internet access, and the registry has to exist, before the apps are back.
- A database that is paused while it is backed up is restored as after a power cut. That works for PostgreSQL, MySQL and SQLite; for others, write a dump to the data directory.
- Two apps cannot both use the same port in `ports` on one host. Apps on different hosts reach each other through `https://<name>.<domain>` or `ports`, not by the short name.
- The app itself is responsible for sign-in. It can use the identity service, but the client has to be registered there separately.
