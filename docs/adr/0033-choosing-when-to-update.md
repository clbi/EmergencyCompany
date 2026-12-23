# 33. Choosing when to update, and updates from our other projects

Status: decided (Claes asked that an installed instance gets the choice to update itself over the internet when something has changed here or in the other projects; the details are Claude's assumptions)

## Context

An installed environment already updates itself from signed releases on Sundays at 05:00 ([ADR 0021](0021-uppdateringar-i-drift.md)). But nobody was asked, nobody could do it at once, and what was new was not shown. A change in one of our other projects only came along when someone had moved its pinned version in the Makefile by hand ([ADR 0019](0019-uppdateringar.md)).

## Decision

### The Updates page

- The conductor has a page **Updates** with the installed version, the downloaded one, what is new in it, the services that have a new image, and how the latest update went. *new version* is shown next to it in the menu on every page.
- **Look for new versions** does at once what the night does: the conductor looks for a release and downloads it, and each host pulls its container images (`POST /v1/images/pull`). Nothing is restarted.
- **Update now** does at once what the maintenance window does, with the same code and the same protection: signatures, one host at a time, stop at the first host that does not come back. It is refused while the plan runs a step or a backup is running.
- The administrator chooses when new versions are installed: **by themselves on Sundays at 05:00**, which is the default and what happened before, or **only when I say so**. With the second choice they are still downloaded at night, and can be installed at once or approved for the next Sunday. An approval is for one time.
- The choice covers our programs, the kernel and the images. The Ubuntu packages' security updates are always installed at night, and a machine that has to restart for them does so on Sunday.
- The choice and the latest update are in `updates.json` in the conductor's state directory, since they are about the operation and not about what the company looks like. If the file cannot be read, nothing is installed without an approval. The conductor restarts last in an update, so the result is written by the process that starts after it.

### What is new

- The version file gets `changes`: the commit subjects on `main` for the last ten releases (`scripts/changes.sh`). It is signed with the rest, and the conductor needs no other source than the release. The page shows those newer than the installed version.

### Our other projects

- **socd, the CCCP server, the CCCP audit and unattended-installer** are part of the release and pinned to a commit. The workflow *Own projects* runs every night before the release and tries the latest commit of each, one at a time: it moves the pin on a branch, runs all of CI on it, with the tests against the real socd and CCCP server, builds the programs that CI does not, and only then puts it on `main`. The night's release then includes it.
- A version that does not pass stays on its branch `bump/<project>` and is not tried again by schedule. The weekly issue lists it until someone has made the changes it needs.
- **ProWiki, TootitHR** and other own apps are container images. The hosts pull them every night, and they are among the services on the Updates page.

## Consequences

- What is merged in one of these projects can reach every installed environment without anyone looking at it here. Our tests and the rollback are the protection, and those who want more choose to approve first.
- The full rebuild in QEMU runs every night but does not hold back the release.
- An environment has to get this version in the old way first, on a Sunday. Releases from before it have no list of what is new.
- With *only when I say so*, an environment nobody looks at gets no fixes in our programs or the services' images. The menu shows it, but no alert is raised.
