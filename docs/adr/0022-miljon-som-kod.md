# 22. The environment as code

Changed by [ADR 0045](0045-the-conductor-is-the-git-server.md): the conductor itself is the Git server, and pull requests are change proposals on its Environment page. Read "The environment repo and the Git server" and the first point of "Review and reconciliation" as history.

Status: decided. Claes: "för att underhålla miljön som kod, hur gör vi det på bästa sätt?" ("to maintain the environment as code, what is the best way to do it?") and "om fler ska hjälpa till efter dirigenten är i gång borde vi inte ha en enkel git server som vi kan deploya ut förändringarna med?" ("if more people are to help once the conductor is running, shouldn't we have a simple Git server we can deploy the changes with?"). Claes has chosen three things. Both the GUI and the file must be able to change the environment. We are to have our own Git server in the environment. Deviations are to raise alerts and be fixed with one click. The details below are assumptions made by Claude.

## Context

Today what describes the company's environment lives in several places in the conductor's state directory `/var/lib/emergencycompany/dirigent`. The answers to the plan's questions are in `plan.json`. What is changed in the GUI afterwards is in about ten other files: `katalog.json`, `hosts.json`, `m365.json`, `backup.json`, `backupdiskar.json`, `exportpaket.json` and more. The secrets are in `hemligheter.json`.

The plan's steps are idempotent, and an answer can be changed with `plan.ChangeAnswer` so that the step that asked the question is rerun. If another step has already finished with the answer, however, it can't be changed without reinstalling. There is no way to see who changed what, to go back to an earlier state or to review a change before it runs. Nor is there any way to detect whether someone has changed something behind the conductor's back.

## Decision

### The company description

- The whole desired environment is described in one file, `company.yaml`. It contains:
  - the company (name and domain)
  - the network (LAN, WAN and the services' addresses)
  - the hosts and which services run where
  - users and groups in the directory
  - shares
  - VPN devices
  - Windows join
  - client management's programs and policies
  - M365
  - backup schedule and backup disks
  - the options that are on
- The file has a field `version: 1` and a JSON Schema in the repo (`docs/company.schema.json`), so that an editor can help and the conductor can reject errors before anything runs.
- **No secrets.** Passwords, keys and the recovery key stay in the conductor's vault and the backup. The file only refers to them by name (`hemlighet: m365.app`). The users' passwords and passkeys are never in the file.
- The plan's questions, the CSV import and the export package ([ADR 0012](0012-exportpaket.md)) become ways of filling in the file. The plan only asks the questions the file doesn't already answer.

### The environment repo and the Git server

- The file lives in the **environment repo**, a Git repo. During the build it exists only on the conductor (`/var/lib/emergencycompany/dirigent/miljo.git`).
- The plan gets the service **Git server** (Forgejo, the free fork of Gitea) at `git.<domain>`. It is built from a pinned version, like socd and CCCP ([ADR 0017](0017-cccp.md)). Sign-in happens with passkey via the identity service (OIDC). Members of the directory's group `admins` may write to the environment repo, and everyone else may read.
- When the Git server is up the conductor pushes the repo there. After that `main` on the Git server applies. The conductor has an account of its own (`dirigenten`) with a key in the vault.
- Whoever wants to change something creates a branch and a pull request. `main` is protected: humans may not push directly to it, only merge a pull request. The conductor's account is the exception.
- The Git server's data and the environment repo are included in the backup ([ADR 0014](0014-backup.md)). A mirror off site, for example a private repo on GitHub, can be added as an option later.

### Changes in the GUI become commits

- Everything in the GUI that changes the desired environment writes to `company.yaml` and makes a commit on `main`. The author is the signed-in administrator, and the message describes the change ("Lägg till användaren anna i ekonomi", "Add the user anna to ekonomi"). This also applies to the answers to the plan's questions.
- The GUI always reads from the file, so the GUI and the repo can't show different things.
- If `main` has changed since the conductor read it, the conductor first fetches the new changes and redoes its change on top. If that isn't possible, because the same line has been changed, the change is rejected in the GUI with a message about what clashed.
- If the Git server is down the conductor makes its commits in the local copy and pushes them when it is up again. The GUI shows that the repo is out of sync.

### Review and reconciliation

- The Git server notifies the conductor (webhook) when a branch or pull request changes. The conductor tries out the file and sets a **commit status** with the result. The status says whether the file is valid, which steps will be rerun, and what can't be changed without reinstalling. It is also added as a comment in the pull request.
- When `main` changes, the conductor does a **reconciliation**. It compares the new file with the previous one and reruns the steps affected, in the plan's dependency order, as a new run in the GUI. Each step declares which parts of the file it reads, so that the plan engine can work out which steps are affected. This replaces today's `ChangeAnswer` with a more general variant.
- Some fields can't be changed in a running environment, for example the domain and the Windows join. They are marked in the schema. A pull request that changes them gets a red commit status explaining why.
- If the reconciliation removes something, for example a user or a service, it is removed. Data in a service that is removed is not deleted immediately. It remains in the backup and on the host for 30 days. A service that moves to another host (ADR 0024) leaves its data on the old host in the same way.
- If a step fails the reconciliation stops, as the plan does today. This is shown in the GUI and raises an alert in socd. The previous version of the file remains as "last reconciled" until a new reconciliation succeeds.
- **Going back** in the GUI means choosing an earlier commit. The conductor then creates a new commit with that state, and it is reconciled like any other change.

### Deviations

- Steps that build something that can be changed behind the conductor's back get a check that compares the real state with the file. This applies, for example, to the firewall rules, the DNS zones, the directory, the services' containers and the hosts' networking.
- The conductor runs the checks every hour and after every reconciliation. A **deviation** is shown on a new page in the GUI, and socd gets a log event with the rule `ec-avvikelse` in `rules/emergencycompany`.
- The conductor never fixes things itself. On the Deviations page an administrator chooses one of two things:
  - **Fix** (_Rätta_). The step is rerun so that the real state becomes as in the file.
  - **Take into repo** (_Ta in i repot_). The real state is written into the file as a commit. This is only possible where the check can describe the state as fields in the file, for example a DNS record or a user in the directory.

### Rebuilding from the file

- The conductor can be installed with a `company.yaml` instead of the technician answering questions. The file can come from a USB stick, an export package or the environment repo in a backup. The plan then only asks about what is missing from the file, for example secrets that don't come from the backup.
- The test of the whole restore in QEMU (`image/e2e`) gets a case that builds the environment from a `company.yaml`. The case checks that a new reconciliation afterwards changes nothing.

## Consequences

- There is a history of all changes to the environment, with who made them, and it is possible to go back.
- Several people can help at the same time without sitting at the conductor. They make changes via pull requests that the conductor tries out before they are merged.
- Each step needs to declare which parts of the file it reads, and the steps that can deviate need a check. That is most work in steps written for a single run.
- The conductor's state files remain for what isn't desired environment: the steps' state, secrets, the hosts' certificates and the backup's status.
- The Git server is one more service to keep up to date, with the same routine as socd and CCCP ([ADR 0021](0021-uppdateringar-i-drift.md)).
- Whoever can merge to `main` can change the whole company's IT. The group `admins` must therefore be kept small, and all merges are logged in socd.

## Addendum 2026-12-21: English keys

The file was renamed from `foretaget.yaml` to `company.yaml`, and its keys became English (format version 2), as everything else in the code. A version 1 file (Swedish keys) is upgraded when it is read, from an old commit, a USB stick or an export package, and the next commit writes it as `company.yaml`. The plan's question IDs became English too; saved plans are translated when they are loaded. The Forgejo org and repo (`foretaget/miljo`) keep their names so that existing clones keep working.
