# 30. The Windows deployment shares its parts with unattended-installer

Status: decided (Claes asked for the shared base, USB and choosing programs; the details are Claude's assumptions)

## Context

[clbi/unattended-installer](https://github.com/clbi/unattended-installer) makes USB sticks that install Windows without questions, for one's own computers, with programs from winget. The conductor had its own answer file ([ADR 0008](0008-windows-klienter.md)) and could only install over the network or as VMs. Claes wants both to share a base, so that a stick and this project give the same result, and to choose which programs the computers get (2026-12-21).

## Decision

### What is shared

unattended-installer owns three files, and `internal/unattended` has copies from a pinned commit (`UNATTENDED_INSTALLER_VERSION` in the Makefile, renewed with `make unattended-installer`; CI checks that they match):

- `autounattend.template.xml`, the answer file, with a small template syntax that both PowerShell and Go fill in. An unknown name in the template is an error in both.
- `windows-apps.json`, the list of programs to choose from.
- `Install-Apps.ps1`, which installs programs with winget.

The files are embedded in the binaries, so a rebuild from the USB stick does not need GitHub for them. A submodule or a download during the build would have made the build depend on it.

### Programs

- `klienter.apps` in `foretaget.yaml` lists winget ids. The Computers page edits the list with checkboxes; every change is a commit ([ADR 0022](0022-miljon-som-kod.md)).
- The client agent installs them, not the answer file. The programs are therefore the same however the computer was installed, and a change reaches the computers already in use.
- The agent runs as SYSTEM and installs for all users. Programs with only a per-user installer (Slack, Discord and Spotify in the list) are not offered here; a stick for a private computer still offers them.
- A failed program is tried again after an hour and, after five failures, once a day. The chosen programs are upgraded once a day at the hour for updates. A program that is taken off the list is not uninstalled.
- `klienter.program` remains, for the company's own packages and for Mac.

### USB stick

- The Computers page gives `emergencycompany.json`, a config for unattended-installer's `New-WindowsUsb.ps1`. The stick gives the same answer file as the network installation: joining, administrator account and `setup.ps1`.
- The computer gets a name from Windows, since the stick can be used many times.
- Secure Boot can stay on, because the stick boots Microsoft's own files.
- By default Windows Setup asks for the disk. Erasing it without asking is a choice at the download, since a stick can end up in the wrong computer.
- The file and the stick hold the administrator password and the password of the join account. The download is logged and the page says so.

### setup.ps1

- `RunSynchronousCommand` takes [at most 259 characters](https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-deployment-runsynchronous-runsynchronouscommand-path). Our command was longer. The script that fetches `setup.ps1` is now in the answer file's `Extensions` and is started by a short command.
- `setup.ps1` no longer contains the agent's checksum but fetches it over HTTPS with the company CA. Its own checksum, which the answer files pin, then only changes when the script does, and a stick keeps working when the agent is updated.

## Consequences

- An environment built before this has to run the steps for client management and network installation once more after the update, since `setup.ps1` changed.
- Microsoft does not officially support the winget command line as SYSTEM. unattended-installer's CI installs a program that way on Windows, so that a change there is noticed.
- The programs come from the internet. A computer without it gets them later.
- The stick only works on the company network, since `setup.ps1` and the domain are only there.
- The Ubuntu, Fedora and RHEL sticks from unattended-installer are not connected to this. Those computers are connected with `install.sh` ([ADR 0015](0015-mac-och-linux-klienter.md)).
- A whole Windows installation still cannot run in CI. It has to be tested on a real computer.
