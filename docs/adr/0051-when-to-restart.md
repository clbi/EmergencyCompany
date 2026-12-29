# 51. When to restart, and what a look for updates checked

Status: decided (Claes asked to choose when and how often restarts are done, and to see which components a look for updates checked; the details are Claude's assumptions)

## Context

The maintenance window was always Sundays at 05:00 ([ADR 0021](0021-uppdateringar-i-drift.md)). A company that works on Sundays, or has its machines off then, could not move it. **Look now** only answered that everything was up to date, not what had been looked at.

## Decision

- The **Updates** page has *When to restart and install*: every day, every week, every other week or once a month (the first such weekday), with a weekday and a time. The default is Sundays at 05:00, as before.
- It is one window for everything: machines that wait for a restart, services with a new version, our programs and the kernel. If new versions are installed by themselves or after an approval is still a separate choice ([ADR 0033](0033-choosing-when-to-update.md)).
- Every other week starts with the first such day after the choice was saved.
- There is no *never*. A machine that never restarts keeps running the old kernel and libraries.
- The window can now be at the same time as a backup or a step in the plan. It waits for them, at most two hours. After that nothing is restarted until the next window, an approval still holds, and the page says why.
- A window that is missed because the conductor is off is not made up for, since a restart at another time than the chosen one is worse than a late one.
- The page lists **what was checked**: our programs with the services that run on them, each container image on each host with the services that use it, and each machine's security updates. Each is up to date, new or failed with the reason. The list fills in while the look goes on, and the latest one is kept in `updates.json`.
- The host tells which images it looked at in its answer to `POST /v1/images/pull`. A host with an older host agent gets one line for all its images.

## Consequences

- With *once a month*, a security update that needs a restart can wait for up to five weeks. **Update now** does it at once.
- The window follows the conductor's clock.
