# 39. When to look for updates

Status: decided (Claes asked to set when and how often the Updates page looks for updates, because socd warned that a host had not been updated in three days; the details are Claude's assumptions)

## Context

The times were fixed: Ubuntu's security updates at 04:00, the hosts' container images at 04:00 and a new release at 04:15. A company may have its machines off at night, and nobody could make a machine try again.

The alert *has not had security updates in three days* was also wrong for new machines. A machine that had never installed any counted as too old at once, so socd got the alert within an hour of the installation. The alert did not say why, and neither did any page.

## Decision

- The **Updates** page has *When to look for updates*: every 3, 6 or 12 hours, every day or every week, and a time. The default is every day at 04:15, as before. **Look now** does the same at once.
- Each time, the conductor looks for a release, the hosts pull their container images, and **all machines install their security updates**. The conductor starts all of it, so there is one schedule. A time missed because the conductor was off is made up for a quarter of an hour after it starts.
- When new versions are *installed* is still a separate choice ([ADR 0033](0033-choosing-when-to-update.md)).
- A host installs security updates with `POST /v1/security-updates`: `apt-get update` and `unattended-upgrade`, in a systemd unit of its own, with the same origins, blacklist and lock as the nightly run. Unlike the nightly run it does not care that one has already been done that day, and it counts package lists that could not be fetched as a failure. It needs nothing new in the image, so machines already installed get it with the programs.
- **The nightly run at 04:00 remains** whatever the schedule is, so that machines get security updates also when the conductor is off. The hosts' own pull of images at night is only done if the conductor has not asked for eight days.
- A machine that has not had its first security updates counts the three days from when it was installed.
- The Updates page shows for each machine when security updates were last installed, and why the latest try failed. The alert's log line has the reason too.

## Consequences

- With a time during the day, a security update may restart a program, such as Podman or libvirt, while people work. Machines are still only restarted on Sundays or with *Update now*.
- The schedule follows the conductor's clock.
- The full rebuild in QEMU installs security updates for real on every machine, so that a fault in the image is noticed.
