# 40. A way back to the conductor on its own screen

Status: decided (Claes asked for something simpler than Alt+F4, which was not described anywhere; the solution is Claude's assumption)

## Context

The GUI on the conductor's own screen runs in Chromium in kiosk mode, without tabs or an address bar. A link to a service, such as the chat, socd or CCCP, opens in a new tab that covers the GUI, and nothing on the screen led back.

## Decision

- A small browser extension puts a button, **Back to the conductor**, in the lower left corner of every page that is not the conductor's. **Alt+Home** does the same, also where an extension may not add a button (certificate warnings, PDFs).
- Going back shows the conductor's page as it was left, and closes the other pages, since kiosk mode gives no way to reach them.
- When a page does not open, the extension shows its own page with the button and *Try again* instead of the browser's error page. Certificate warnings are left alone, so that the technician can still choose to go on.
- The GUI's menu tells about Alt+Home, only on the conductor's own screen.
- The extension and the script that starts Chromium are in the conductor's program (`internal/kiosk`), which installs them when it starts. Machines that are already installed then get them with an update, which only replaces programs (ADR 0021).

## Alternatives

- **Chromium with tabs instead of kiosk mode.** The address bar and the menus come with it, and closing the last tab closes the GUI.
- **Open the services in the same tab.** The services have no link back either, and the conductor's page would lose what was being filled in.
- **A button in each service.** Mattermost, Microsoft 365 and the company's own apps are not ours to change.

## Consequences

- The button can cover something in the lower left corner of a page. Alt+Home and the services on another computer are not affected.
- The extension can read every page that is shown on the conductor's screen. It sends nothing anywhere, and has no code from outside the program.
- What was being written on another page is lost when going back.
