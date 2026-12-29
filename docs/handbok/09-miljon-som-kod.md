# 9. The environment as code

The company's whole desired environment is in one file, `company.yaml`, in a Git repo the conductor keeps: the company and the domain, the network, users and groups (each group is also a share on the file server), DNS records, the firewall's openings, the backup's time and disks, the users' VPN devices, the options that are on (for example Microsoft 365 with passkey) and client management's programs and policies. The file contains no secrets; they are in the vault. The decisions behind it are in [ADR 0022](../adr/0022-miljon-som-kod.md), and the fields in [docs/company.schema.json](../company.schema.json).

## Where to make changes

Changes can be made in two ways, and both end up in the same repo:

- **In the conductor's GUI**, as usual. Each successful change becomes a commit with the signed-in user as author. What the plan itself changes is attributed to *Dirigenten* (the conductor).
- **In the file**, with a [change proposal](#change-proposals) on the Environment page, or from your own computer with [git](#git-on-your-own-computer).

The **Environment** page in the GUI shows the file, the history and the reconciliations. **Go back here** makes a new commit with the file as it was then.

## Reconciliation

Every time `main` changes the conductor reconciles: it compares the new file with the last reconciled one and reruns only the plan steps affected, for example *Directory users and groups* when a user has been added, or DNS when a record has changed. The state is shown under *Reconciliation* on the Environment page.

The domain (`company.domain`), the network (`network.subnet`) and the Windows join (`windows.join`) are **fixed**: once set they cannot be changed in a running environment without reinstalling. Such a change is rejected, and the alert *The reconciliation against company.yaml failed* appears in socd. Then go back to the previous version on the Environment page. The exception is the network, which can be changed on the **Network** page, where the machines move with it ([chapter 2](02-installation.md#if-you-make-a-mistake)); the file is then updated by itself.

### Programs and policies for the computers

Client management's policy is under `clients` in the file. The Computers page edits `apps`, the programs from winget for the Windows computers, and `ubuntuApps`, those for the Ubuntu computers ([chapter 5](05-windows-och-m365.md)); the rest is set only in the file. Without it the computers install updates automatically at 03:00. For example:

```yaml
clients:
  updates: {automatic: true, hour: 3, deferFeatureDays: 30}
  apps: [Mozilla.Firefox, 7zip.7zip]
  ubuntuApps: [apt:vlc, snap:spotify]
  registry:
    - {key: 'SOFTWARE\Policies\Microsoft\Edge', name: HomepageLocation, type: string, value: 'https://intra.contoso.se'}
  programs:
    - {name: firefox.msi, detectKey: 'SOFTWARE\Mozilla\Mozilla Firefox'}
    - {name: firefox.pkg, platform: darwin, detectFile: /Applications/Firefox.app}
    - {name: google-chrome-stable.deb, platform: linux, detectFile: /usr/bin/google-chrome-stable}
```

`programs` is for your own packages and for Mac. A program uploaded to client management needs no `url` and `sha256`. Every program needs `detectKey` (Windows) or `detectFile`, so that it is not installed again at every check-in. The built-in hardening ([ADR 0016](../adr/0016-hardning.md)) is always on and is not in the file.

### VPN devices and backup disks

The conductor writes the users' VPN devices and the prepared backup disks to the file itself. Removing a device from the file removes it from the VPN, for example a lost phone. New devices are added on the VPN page or with a phone profile on the Users page, and new disks on the Backup page, since they need a key or the disk itself.

### Which host runs a service

All services run on the router, the first host, until the file says otherwise. To move a service, list it under another host in `hosts`:

```yaml
hosts:
  - name: vard1
    services: [idp, pki, socd]
  - name: vard2
    services: [chatt, filserver, valv]
```

The services that can be moved are `pki`, `idp`, `valv`, `chatt`, `socd`, `waf`, `cccp`, `filserver`, `sambaad`, `klienthantering` and `windeploy`. The router's own services (firewall, DNS, NTP, DHCP, the directory, RADIUS, VPN) and the backup store stay on the router. A service not listed runs on the router.

When the change is merged the conductor backs the service up on the old host, stops it there, restores it on the new host and starts it. The service keeps its address and name, so the computers notice nothing but a short break. The old host keeps the data for 30 days and then deletes it; the backup has it as usual. If the old host does not answer, nothing moves and the step on the Plan page says why. The decisions are in [ADR 0024](../adr/0024-services-on-several-hosts.md).

### The company's own apps

**ProWiki** and **TootitHR** are ready-made: open the page **Apps**, give the first administrator's e-mail address under "Ready-made apps" and press **Add**. The conductor adds the app, its database, the passwords and the sign-in. After a few minutes the app is at `https://wiki.<domain>` or `https://hr.<domain>`, and everyone signs in with their company account. Everyone who signs in needs an e-mail address on the page Users.

Any container image can run in the environment. Fill in the form on the page **Apps**, or list the app under `apps`:

```yaml
apps:
  - name: orders
    image: ghcr.io/contoso/orders:2.4   # always with the registry
    port: 8080                          # where the app answers http in the container
    data: /data                         # kept and backed up
    env: {LOG_LEVEL: info}
    secrets: {DATABASE_PASSWORD: orders.db}
  - name: orders-db
    image: docker.io/library/postgres:17
    data: /var/lib/postgresql/data
    secrets: {POSTGRES_PASSWORD: orders.db}
```

The conductor starts the apps and answers at `https://orders.<domain>` with a certificate from the company CA. In the example `orders` reaches its database at `orders-db:5432`, since both run on the same host.

- **Secrets** are set on the page Apps, never in the file. The file only has their names. An app whose secret has no value is not started.
- **Private images** need a sign-in to the registry, also on the page Apps. For GitHub: the registry `ghcr.io`, your user name and a personal access token (classic) with the scope `read:packages`.
- **A new version**: change the tag in `image`. If the tag stays the same (`:latest`), the image is downloaded at night and the app restarts in the maintenance window (Sundays at 05:00, or the time chosen on the **Updates** page); **Update now** does it at once.
- **Another host**: set `host`. The data moves along through the backup.
- **An image that does not run as root** needs `owner`, the user's number, to be allowed to write in `data`.
- **Sign-in with the company account**, for apps that support OpenID Connect: `signIn: {redirects: [/oauth2/callback]}`, with the path the app's documentation gives. The issuer is `https://id.<domain>`, the client ID `app-<name>`, and the client secret is the secret `<name>.sign-in`, which the conductor makes; give it to the app under `secrets`. The app has to trust the company CA, which it finds in `/etc/ec/ca.crt`.
- **Other ports** than the web go under `ports`, for example `[{port: 1883}]`. They are opened in the company network, not on the internet.
- **Removed**: the app stops at once. Its data stays on the host for 30 days, and then only in the backup.

If something is wrong, the step **Own apps** in the plan and the page Apps say what, and **Show log** shows the app's own log.

### The web application firewall

The sign-in service, the chat, the vault, the intranet, CCCP and the own apps are behind a web application firewall, which stops requests that look like attacks. An app with other `ports` than the web is not, since its name leads to the host.

- **What it stops** is in socd, on the page **WAF**. There you also approve the rules it suggests, make exceptions and block addresses. An address can be blocked straight from an alert.
- **How strict it is** is set on the page **Apps**, or in the file:

```yaml
waf:
  mode: block        # block, detect (only log) or off
  apps:
    orders: detect   # an app or service that differs
```

- **Someone gets the page "The request was blocked"** in their ordinary work: note the reference on the page, look it up in socd and make an exception. Until then, set the app to **Only log attacks**.
- **Everything is down but the hosts run**: turn the firewall off on the Apps page. The names go straight to the services again within five minutes. Sign in to the conductor with the code from its screen if the sign-in service does not answer.

An environment from before the firewall gets it when the step **Web application firewall** is run on the Plan page. The decisions are in [ADR 0035](../adr/0035-web-application-firewall.md).

## Change proposals

A change that someone else should look at first is made as a proposal. Press **Propose a change** on the **Environment** page, edit the file and write what the change is about. **Check it** says what it would do before anyone else sees it. The proposal's page shows:

- whether the file is valid (errors are given with their line);
- which changes it makes, in plain language, and the lines that differ;
- which steps are rerun when it is merged;
- whether it touches a fixed field and therefore cannot be merged.

Others can comment on it and edit it. **Merge** puts it on `main`, and the conductor reconciles. If `main` has changed meanwhile the proposal's changes are put on top. If both changed the same thing the page says what, and the proposal has to be edited first. If someone changed the proposal after you opened it, you have to look at the new version before you can merge.

Anyone signed in to the conductor can merge, also their own proposal. Every merge is logged, and socd shows *{user} merged a change to the environment*.

## Git on your own computer

Whoever prefers their own editor fetches the repo with git. This works when the step **Git server for the environment repo** is done on the Plan page.

1. Sign in to the conductor with your own account, not with the code from its screen, and make an **access key** on the Environment page, one for each computer. The key is shown once.
2. Clone the repo with the command on the page. The user name is your own, and the password is the key:

   ```
   git clone https://anna.svensson@git.<domain>:8443/company.git
   ```

3. Commit in a branch and push it. The branch becomes a proposal on the Environment page, and git answers with the link:

   ```
   git switch -c new-printer
   git commit -am "Add the new printer to the DNS"
   git push -u origin new-printer
   ```

Pushing to the branch again updates the proposal. `main` cannot be pushed, and a key cannot merge, so a stolen key cannot change the environment by itself. Only `company.yaml` is merged; other files in the branch are left out, and the proposal says so.

A key works for 90 days and only while its owner is in the group `admins`. Remove it on the Environment page if the computer is lost.

**The certificate** is from the company CA. The company's Linux and Mac computers trust it if git uses the system's certificates. On Windows, tell git to use the certificates in Windows. The company CA has no revocation list, so that check is turned off for this address only:

```
git config --global http.sslBackend schannel
git config --global http.https://git.<domain>:8443.schannelCheckRevoke false
```

## Deviations

Every hour, and after every reconciliation, the conductor checks that the environment is as the file says: the directory's users and groups, the firewall on the router and the openings in `firewall.open`, the router's network cards (the LAN card is up with the router's address and those of the services on the router, the WAN card exists), that the services are running and that the DNS records answer correctly. Whatever differs is shown on the **Deviations** page and raises the alert *Deviation from company.yaml* in socd. The conductor doesn't fix anything by itself; you choose:

- **Fix** makes the environment match the file again: reruns the affected step or restarts the service.
- **Take into repo** makes the current state the desired one, with a commit in your name. This only works for things that are in the file, for example a user added directly in the directory.

A deviation in the firewall means someone changed the rules behind the conductor's back. Take it seriously: Fix it, and investigate who was on the router (see the alerts for SSH and sudo).

## Building the environment from a file

If you have a `company.yaml` from before, for example from an environment repo from another installation, the environment can be built from it. The plan then only asks about what isn't in the file, and users, groups and DNS records are created by the plan's steps.

- **The USB stick:** put the file named `company.yaml` in the root of the USB stick's visible partition (the one shown when the stick is plugged into an ordinary computer) before you install the conductor. The conductor loads it once, the first time it starts. A file that can't be loaded raises an alert in socd; fix the file and load it in the GUI instead.
- **The export package:** `ec-export -company-file company.yaml …` includes the file in the package, and it is loaded when the package is loaded on the Export package page.
- **The GUI:** *Load a company.yaml* at the bottom of the Environment page. Do it before you answer the plan's first questions.

The domain and network in the file are only used if they aren't already set. If the file says something other than what the environment was installed with, the file is rejected, since that requires a new installation.

**Restore from backup** needs none of this: the environment repo is included in the conductor's backup and comes back with its whole history. The plan's answers are taken from the file when the conductor starts.

After the plan is done a new reconciliation should change nothing, and the Deviations page should be empty. This is also checked in the test of the whole restore (`image/e2e`).
