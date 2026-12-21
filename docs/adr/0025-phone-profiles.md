# 25. Phones get a profile by email, not MDM

Status: decided (Claes chose profiles before MDM and wants to send them when a user is created; the details are Claude's assumptions)

## Context

The company's phones need the company CA, the Wi-Fi and the VPN. Real MDM needs accounts and certificates at Apple and Google and suits a new start after ransomware badly. The VPN page only works for someone who already trusts the CA and is on the network.

## Decision

- On the Users page the technician ticks *Email a phone profile with instructions* for the people who are to have one, or presses *Phone* on an existing user. The profile can also be shown and downloaded in the GUI, for when there is no mail server.
- An iPhone gets one `.mobileconfig` with the CA, the Wi-Fi (EAP-TTLS with the username filled in) and a WireGuard tunnel. Android has no such format, so an Android phone gets a WireGuard file, the CA and written steps for the Wi-Fi.
- Each profile is a device of its own in the VPN, visible on the user's VPN page and in `foretaget.yaml`. The conductor makes the key, sends only the public one to the VPN service and does not save the private one. A lost profile is replaced by a new one.
- If the email cannot be sent, the device is removed from the VPN again. If the user is deleted, all their own devices are removed.
- The email goes through a mail server the technician enters (SMTP), always encrypted and with a verified certificate. The settings are in `mail.json` in the conductor's state and the password is among its secrets.
- The email never contains the password. It is handed over separately, as before.

## Consequences

- The email contains a VPN key. Whoever reads it reaches the company network, but still has to sign in to every service. The instructions ask the user to delete the email, and the device can be removed on the Users page. If that is too much of a risk, hand the profile over in person.
- The iPhone profile is unsigned, because the phone does not trust the company CA before it is installed. The phone says so, and the user must also turn on the certificate under Certificate Trust Settings.
- The VPN is turned on by hand on phones. All name lookups go through the tunnel when it is up, so an always-on tunnel would leave the phone without internet when the office is down.
- The conductor cannot lock or wipe a phone. That needs MDM.
- Disabling a user does not remove their devices from the VPN; deleting does.
- Not tried on real phones.
