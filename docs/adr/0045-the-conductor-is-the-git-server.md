# 45. The conductor is the Git server

Status: decided. Claes: "Kan vi bygga om git-servern nu då?" ("Can we rebuild the Git server now, then?"). The details are Claude's assumptions. Replaces the Git server in [ADR 0022](0022-miljon-som-kod.md).

## Context

The environment repo lived in Forgejo, a complete site for hosting code, which we used for a single repo with a single file. Its version 11 has had no security updates since July 2026. It brought an address, a container, an account and a token for the conductor, a sign-in, a webhook, a branch rule and a copy of the repo that could be out of step with the conductor's own. The conductor already has the repo, git, the review of a change and an Environment page.

## Decision

- **The conductor serves git** at `https://git.<domain>:8443/company.git`, with a certificate from the company CA (`internal/githttp`). It runs git's own `upload-pack` and `receive-pack` against the repo it already works in, so there is one copy and nothing to synchronise. `git` is a name in the DNS for the conductor's address.
- **Pull requests are change proposals** on the Environment page: a branch with a title, a description, comments and the conductor's review. They are made there, or by pushing a branch. The proposals are in `proposals.json` beside the repo.
- **A merge is one commit on `main`**, with the proposal's author. If `main` has moved, the two are merged field by field in the same way as changes in the GUI, not line by line. Only `company.yaml` is merged. The merge is refused if the branch is not what the person looked at.
- **git signs in with an access key**, since git cannot use a passkey. A person makes it when signed in with their own account. Only its hash is stored, it works for 90 days, and every request checks in the directory that the owner is still the same account, enabled and in `admins`.
- **A key cannot merge.** It lies on somebody's disk, while a merge can change the company's whole IT. Merging needs a sign-in to the conductor. `main`, tags and all other names than branches cannot be pushed.
- **What a stranger can use is limited.** The key is checked before anything else in the request is read. An upload is at most 8 MB, at most eight git processes run at once, and each for at most two minutes.
- **No migration.** Nobody runs the system yet. Forgejo, its steps and its data are simply gone, and the addresses after it move down: the intranet is `.22`, the email server `.23` and the web application firewall `.24`.

## Consequences

- One product less to update, and about one container less on the USB stick, the hosts and in the backup. The proposals and keys follow the conductor's backup.
- The conductor has a second open port, 8443, to the company network. It is not behind the web application firewall, like the rest of the conductor.
- git does not answer when the conductor is off. Nothing could be reconciled then anyway.
- There is no site for other repos. A company that needs one can run it as an own app ([ADR 0026](0026-own-apps.md)).
- One person can still merge their own proposal, as before. Requiring a second person can be added later.
