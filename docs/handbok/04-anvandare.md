# 4. Users, sign-in and vault

## Adding the users

The **Users** page works as soon as the step **User directory (LDAP)** is done. There are three ways:

- **From a collected package**: *Load and start* on the Export package page creates the accounts and shows the initial passwords there.
- **From the export package**: the button *Get the users from the export package* shows a preview. Inactive accounts and built-in accounts are not included.
- **From CSV**: a file with a header row, first name and last name, optional username, email, phone, role and groups. Semicolon, comma or tab as separator. If the username is missing, `firstname.lastname` is suggested.
- **One at a time**: first name, last name, username, email, phone number and role, *Create and generate password*.

Each new user gets an **initial password**. The passwords are shown only once. Print them or download the list before you close the box, and hand them over in person. No passwords come along from the old environment. *New password* on a user gives a new one.

Groups are created further down the page. The groups' names are used everywhere: the file server's shares, Teams in M365 and permissions.

## Phones

A phone needs the company certificate, the Wi-Fi and the VPN. Email them to the people who are to have them:

1. The first time, fill in **Email for phone profiles** at the bottom of the Users page: mail server, port, sender and account. Send a test email. Any mail account that allows SMTP with a password works. If the company has [its own email server](05-windows-och-m365.md#the-companys-own-email) this is already done.
2. When you create a user, tick *Email a phone profile with instructions*, choose iPhone or Android and enter an address the person can already read on the phone, usually a private one.
3. Hand over the initial password separately. It is not in the email.

For an existing or imported user, press **Phone** in the list. *Show it here instead* gives the files, the instructions and, for Android, a QR code, without email. The same place lists the user's own devices in the VPN; remove a phone there if it is lost.

The email contains a personal VPN key, so check the address before you send. The step **VPN (WireGuard)** must be done first. If the phone is to get the Wi-Fi, wait until the network's name has been entered in the step **Mac and Linux: connection**. The decisions are in [ADR 0025](../adr/0025-phone-profiles.md).

## The admins group

Members of `admins` may sign in to the conductor, socd and CCCP with their account, become administrators in the vault and domain administrators in Samba AD. If the export package was used, Domain Admins in the old environment become members of `admins`. Go through the group: the old environment must be regarded as compromised. socd raises an alert every time someone is added to the group.

## Sign-in with passkey

The sign-in service is at `https://id.<domain>`. The first time, the user signs in with username and initial password and is offered to create a passkey (Face ID, Touch ID, Windows Hello or a security key). After that they sign in with the passkey in all apps: the chat, the vault, the VPN page, the conductor, socd and, if you chose it, Microsoft 365. Passkeys are managed at `https://id.<domain>/konto`.

Do it yourself first: add yourself to `admins`, sign in at `https://id.<domain>` and create a passkey. Then you can sign in to the conductor's GUI from any computer on the network without the sign-in code.

If someone leaves, disable or remove the account on the **Users** page. They can then no longer sign in through the sign-in service, and a new person who gets the same username does not take over their passkeys. In a service that is already open they can stay signed in for some hours.

Files on the file server are never deleted when a user or group is removed. If a new user or group gets the same name, it starts with an empty folder. The earlier files are then on the file server's host, in `/var/lib/emergencycompany/vardagent/workloads/fileserver/data/previous/`, in a folder named `<name>-<number>` (home directories under `hem/`). They can't be opened over the network.

The same goes for email: a new user or group with an earlier one's name or address gets an empty mailbox. The earlier emails remain on the mail server and in its backup, but can't be opened in the webmail. If you remove a user and add a new one with the same username, wait two minutes in between, so that no email to the new user is lost.

The computer or phone must trust the company CA, otherwise the browser shows certificate warnings. The company's managed computers and phones with a phone profile already do. For other devices, open `http://clients.<domain>` (HTTP, not HTTPS) on the device while it is on the company network and follow the steps for iPhone, Android, Windows, Mac or Linux. The page shows the certificate's fingerprint; compare it with the one on the Plan page under *Install the company CA on phones and other devices*.

### A lost phone or computer

The chat stays signed in for 30 days on each device, also after a new password or passkey. The person signs in on another device, presses **Sign out** in the chat and chooses **On all devices**, and removes the lost device's passkey at `https://id.<domain>/konto`. If they have no other device, disable the account on the Users page and enable it again after five minutes; that ends the chat's sessions too.

## The chat

`https://chat.<domain>` opens in the web browser and needs no setup: everyone in the directory can sign in, and each group has a channel.

- On a phone, turn on the VPN if you are outside the office, open the address and add the page to the home screen. On an iPhone this has to be done before notifications can be turned on.
- The bell at the bottom of the channel list turns on notifications on that device, and has a button that sends a test.

## The intranet

`https://intranet.<domain>` is the page to show the staff first. Everyone in the directory can sign in there. It explains the services and how to use them, and has a contact list with everyone's role, phone number, email and chat name.

- The phone numbers and roles come from the **Users** page. Users from the export package already have them if they were in AD or Entra ID.
- The name in the Chat column opens a chat with that person.
- *Print the list* gives a copy on paper, for when the network is down.

The documents ticked under *Crisis documents* on the Export package page are shown there too, under Documents. Take the tick away and the document disappears from the intranet within a minute.

An environment built before the intranet existed needs the steps Firewall and router, DNS and Sign-in service rerun before the step Intranet with contact list. The decisions are in [ADR 0027](../adr/0027-intranet.md).

## The vault

`https://vault.<domain>` is the staff's place for shared passwords. The conductor adds:

- *RADIUS for the Wi-Fi access points*: the secret for the access points

The conductor also stores the services' own secrets in the vault under `tjanster/`, among them the backup's recovery key, the fallback password for socd, the fallback account for CCCP (`admin`), Windows' local administrator and Samba AD's administrator. Members of the group `admins` see them on the vault's page under **The services' passwords**. They can be shown and copied but not changed there, and each viewing raises an alert in socd (*{user} viewed the service password …*). Vaults started before this change show them after the step Secrets vault has been rerun, which also removes the copies that older versions shared with all staff.

Add yourself what you gathered by hand: sign-in at the domain registrar, the internet provider, the line-of-business systems.
