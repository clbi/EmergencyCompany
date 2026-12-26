# 42. A shortcut to the chat instead of a chat program

Status: decided (Claes approved a chat of our own in the browser, and said that nobody runs the system yet, so nothing has to be migrated; the details are Claude's assumptions). Replaces [ADR 0020](0020-chattprogrammet.md)

## Context

Mattermost is being replaced with a chat of our own that runs in the browser. Mattermost Desktop, which was installed on all computers, then has nothing to connect to. Without it the users have no icon for the chat: Linux has bookmarks in the browsers, but Windows and Mac had nothing.

## Decision

- **Mattermost Desktop is no longer handed out.** The files are gone from the USB stick, and the code that installed and configured the program from client management and the client agent.
- **The chat gets a shortcut**, *Chat*, on the desktop and in the Start menu on Windows and in Applications on Mac. It opens the chat in the default browser.
- The client agent has no function for removing programs, since no computer has the chat program.

## Consequences

- The USB stick shrinks by about 760 MB.
- Windows on ARM and Linux computers need nothing special for the chat.
- A shortcut that a user deletes comes back at the next check-in.
- Not tried on a real Windows computer or Mac.
