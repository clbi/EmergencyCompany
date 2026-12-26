# 42. Removing programs, and a shortcut to the chat

Status: decided (Claes approved replacing Mattermost with a chat of our own in the browser; the details are Claude's assumptions)

## Context

The client agent could install programs but not remove them. When the chat is replaced, Mattermost Desktop ([ADR 0020](0020-chattprogrammet.md)) would stay on every computer and point at a server that no longer exists. The users also lose their icon for the chat: Linux has bookmarks in the browsers, but Windows and Mac had nothing.

## Decision

- **Client management can tell the agent which programs should not be on the computer** (`remove` in the answer to a check-in). The agent looks at every check-in, so a failed removal is tried again, and reports each program as gone or with an error. Whole names are matched, never parts of them.
  - Windows: programs installed for all users by Windows Installer, found by their name under *Installed apps* and removed with `msiexec /x`.
  - Mac: the program is asked to quit and is deleted from `/Applications`.
  - Linux: `dpkg --remove` or `rpm -e`. They refuse when another package needs the one being removed, where `apt-get` and `dnf` would remove that one too.
- **The chat gets a shortcut**, *Chat*, on the desktop and in the Start menu on Windows and in Applications on Mac. It opens the chat in the default browser, and is there already while the chat program is.
- **Mattermost Desktop is not removed yet.** `removeChatProgram` in client management's configuration stops handing it out and removes it. The conductor sets it when the chat is replaced.

## Consequences

- Users' own files and settings are kept, and so are programs that users installed for themselves only.
- A program that is open is closed when it is removed. On Windows the last files can stay until the next restart.
- A shortcut that a user deletes comes back at the next check-in.
- The settings the chat program was given (registry values, the Mac's managed preferences) stay after the removal. Nothing reads them.
- Not tried on a real Windows computer or Mac. macOS may stop the agent from deleting another developer's program; the error then shows in client management's log.
