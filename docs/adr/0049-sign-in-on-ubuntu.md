# 49. The users sign in to the Ubuntu computers with their account in the directory

Status: decided (Claes asked for it, 2026-12-28; the details are Claude's assumptions)

## Context

Ubuntu can be installed over the network like Windows ([ADR 0048](0048-ubuntu-over-the-network.md)), but the technician had to create a local account for each user. On Windows the users sign in with the account they have for everything else, through Samba AD ([ADR 0008](0008-windows-klienter.md)).

## Decision

- The client agent sets up SSSD on the Ubuntu computers in client management: those installed over the network and those connected with `install.sh`. SSSD asks our own directory over LDAPS. A user signs in with the user name and password from the directory and gets a home directory at the first sign-in.
- Samba AD is not involved. It only exists when the company chose it for Windows, and everything Ubuntu needs is in the directory.
- Members of `admins` are administrators of the computers: they can use `sudo` and answer when the desktop asks for an administrator. Everyone else is an ordinary user. `localadmin` remains, for when the directory does not answer.
- The sign-in screen asks for a name instead of listing those who have used the computer.
- **Without the network** the computer accepts the last password it has seen, for 30 days after the user's last sign-in against the directory. The first sign-in on a computer needs the company network, or the VPN tunnel, which is up before anyone signs in ([ADR 0018](0018-vpn-alltid-uppe.md)).
- A disabled or removed user cannot sign in when the computer reaches the directory.
- **The computers' account.** SSSD has to look users up before they have given a password, and the directory does not answer strangers. All Ubuntu computers share an account, `cn=computers,ou=services`, whose password client management hands out over mutual TLS. Since the password is on many computers, the account only sees what signing in takes: names, numbers, groups and whether an account is disabled. It does not see mail addresses, phone numbers or titles, and cannot search for them.
- Everyone has a group of their own on the computers, with the same number as the user. The directory gives everyone the first group 10000, but that is also the first user's number, so that person's own group would have had everyone in it.
- The computers check the directory's certificate against the conductor's CA, which issues it. They get it from client management.

## Alternatives

- **Join Samba AD, like Windows.** It gives single sign-on to the file server. It requires Samba AD also in a company without Windows, an account with the right to join computers, and that passwords are synchronised before they work.
- **Sign-in with passkey through the sign-in service** (`authd`, Ubuntu's own project for that). It is new in Ubuntu 26.04, and has a broker for services like ours. The sign-in would then depend on the sign-in service as well as the directory. It can come later.
- **An account per computer.** A stolen computer's password could then be blocked alone. The shared account sees so little that the extra parts were not worth it.

## Consequences

- Whoever is root on an Ubuntu computer can read the names, user names and groups of everyone in the company. A computer that is stolen keeps that access as long as it has the network, or the VPN until it is blocked in client management.
- The user changes the password as before, not on the computer.
- The file server asks for the password the first time and saves it in the keyring.
- Wi-Fi is set up per user, so the first sign-in on a computer needs a cable.
- An existing local account with the same name as one in the directory wins, and stays a local account.
- Other Linux distributions and Mac are not included. Those users still sign in with a local account.
- The test in Actions (`image/e2e/ubuntu_netboot.py`) signs in on the screen of a computer installed over the network.
