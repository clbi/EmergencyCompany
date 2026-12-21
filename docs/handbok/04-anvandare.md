# 4. Users, sign-in and vault

## Adding the users

The **Användare** (Users) page works as soon as the step **Användarkatalog (LDAP)** (user directory) is done. There are three ways:

- **From the export package**: the button *Hämta användarna från exportpaketet* (Get the users from the export package) shows a preview. Inactive accounts and built-in accounts are not included.
- **From CSV**: a file with a header row, first name and last name, optional username, email and groups. Semicolon, comma or tab as separator. If the username is missing, `firstname.lastname` is suggested.
- **One at a time**: first name, last name, username and email, *Skapa och generera lösenord* (Create and generate password).

Each new user gets an **initial password**. The passwords are shown only once. Print them or download the list before you close the box, and hand them over in person. No passwords come along from the old environment. *Nytt lösenord* (New password) on a user gives a new one.

Groups are created further down the page. The groups' names are used everywhere: the file server's shares, Teams in M365 and permissions.

## The admins group

Members of `admins` may sign in to the conductor with their account, become administrators in the vault and domain administrators in Samba AD. If the export package was used, Domain Admins in the old environment become members of `admins`. Go through the group: the old environment must be regarded as compromised. socd raises an alert every time someone is added to the group.

## Sign-in with passkey

The sign-in service is at `https://id.<domain>`. The first time, the user signs in with username and initial password and is offered to create a passkey (Face ID, Touch ID, Windows Hello or a security key). After that they sign in with the passkey in all apps: the chat, the vault, the VPN page, the conductor and, if you chose it, Microsoft 365. Passkeys are managed at `https://id.<domain>/konto`.

Do it yourself first: add yourself to `admins`, sign in at `https://id.<domain>` and create a passkey. Then you can sign in to the conductor's GUI from any computer on the network without the sign-in code.

The computer or phone must trust the company CA (`https://pki.<domain>/ca.crt`), otherwise the browser shows certificate warnings.

## The vault

`https://valv.<domain>` is the staff's place for shared passwords. The conductor adds:

- *RADIUS för Wi-Fi-accesspunkterna*: the secret for the access points
- *socd (loggar och larm)*: the password for socd
- *CCCP-servern (reservkonto)*: the account `admin` in CCCP, in case the sign-in service doesn't work

The conductor also stores the services' own secrets in the vault under `tjanster/`, among them Windows' local administrator and Samba AD's administrator. Members of the group `admins` see them on the vault's page under **Tjänsternas lösenord** (The services' passwords). They can be shown and copied but not changed there, and each viewing raises an alert in socd (*{användare} visade tjänstelösenordet …*, "{user} viewed the service password …"). Vaults started before this change show them after the step Hemlighetsvalv (secrets vault) has been rerun.

Add yourself what you gathered by hand: sign-in at the domain registrar, the internet provider, the line-of-business systems.
