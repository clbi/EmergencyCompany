# 50. Programs are chosen for the Ubuntu computers like for Windows

Status: decided (Claes asked for it, "as on Windows", 2026-12-28; the details are Claude's assumptions)

## Context

The Computers page has a list of programs that all Windows computers get, installed by the client agent with winget ([ADR 0030](0030-unattended-installer.md)). For Ubuntu there was only `clients.programs`, where the company uploads its own `.deb` files.

## Decision

- The Computers page has a second list, for the Ubuntu computers. It is `clients.ubuntuApps` in `company.yaml`, and each change is a commit like for Windows.
- A program is written `apt:<package>` or `snap:<name>`. apt is Ubuntu's own archive. The Snap Store has the programs that are not there, such as Spotify, Slack and Visual Studio Code. Flatpak is not on Ubuntu from the start and would have been a third place for the same programs.
- The two lists are separate, since the programs have other names and are not the same.
- `internal/ubuntuapps/ubuntu-apps.json` has the programs to tick. Others are added by writing them.
- The client agent installs them for all users, with the same rounds as winget: missing programs at once, failed ones after an hour and, after five failures, once a day. Once a day at the hour for updates it goes through the list again, which updates the apt packages and puts back what someone has removed. snapd updates the snaps itself.
- A snap that needs classic confinement, such as Visual Studio Code, is installed that way. It then has the same access to the computer as a program from apt.
- A program that is taken off the list is not uninstalled, as on Windows.
- Only computers that say they run Ubuntu get the list.

## Consequences

- Google Chrome and other programs that are only on the maker's own site are not in the list. Their `.deb` files can be uploaded and listed in `clients.programs`.
- The programs come from the internet. A computer without it gets them later.
- Anyone can publish in the Snap Store. The list only has programs that were looked at when they were added, but a name that is written by hand is not checked.
- A test in Actions checks every week that the programs in the list still exist (`image/e2e/ubuntu_apps.py`), and the test of the network installation installs one of each kind.
