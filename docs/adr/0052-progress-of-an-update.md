# 52. Progress of an update

Status: decided (Claes asked to see the progress of an update; the details are Claude's assumptions)

## Context

While an update ran, the Updates page only listed what had been started so far. It did not show how much was left, what a step that took long was waiting for, or how far a download of about 1 GB had come.

## Decision

- The conductor asks every machine what it needs before it starts, so the page shows **all steps from the start**, by machine: waiting, running, done or failed with the reason. The running step shows how long it has taken and what it waits for.
- Which services run on our programs is only known when the host has the new programs. Until then one line stands for them; after that each service has its own.
- The bar is the share of steps that are over. It never goes back when steps are added. It is not a share of time, and the page gives no time left: a restart takes minutes and a service seconds.
- A download shows how many MB of the total are fetched.
- The steps are saved in `updates.json` at every change. The conductor restarts last, and the process that starts after it finishes the last step. If anything else was left, the update is shown as stopped.
- The steps have a new name in the file, `stages`. The old `steps` stays, empty, so that a conductor that goes back to an earlier version can still read the file and keeps the administrator's choices.

## Consequences

- While the conductor itself restarts the page cannot get anything new. It keeps showing the last known steps until the conductor answers.
- Sending the programs to a host is one step without a percentage.
