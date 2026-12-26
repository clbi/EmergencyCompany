# 7. Alerts in socd

socd ([ADR 0009](../adr/0009-socd-tar-emot-alla-loggar.md)) receives logs from the conductor, the hosts, all services and the Windows computers, and raises alerts according to the base rules in `internal/services/socd/rules/`. The web interface is at `https://soc.<domain>`; members of the group `admins` sign in with their account and passkey, under *Sign in with your company account*.

If the sign-in service is down, use the fallback password: it is in the vault under **The services' passwords**, but the vault uses the sign-in service too, so keep a copy somewhere safe outside the environment. An account that is disabled cannot sign in again, but a session that is already open lasts up to 12 hours. Restart socd to end all sessions at once.

Under *Sources* on the start page the conductor, each host and each container (`idp`, `dns`, `mattermost` and so on, including your own apps) is a source of its own. A container that is running reports at least every 30 minutes, so one marked *silent* has stopped or its host has lost contact with socd.

Access points and switches that only support unencrypted syslog send to `soc.<domain>` on UDP 514.

Your own rules go in `/data/rules/` next to the base rules and are left untouched by updates.

## The alerts and what you do

Alerts raised before the update to English keep their Swedish titles in socd.

| Severity | Alert | What you do |
|---|---|---|
| critical | **{user} is renaming or deleting very many files on the file server** | This is what ransomware looks like. Disable the account under Users right away and disconnect the computer named in the alert's log lines (client) from the network until it has been investigated. |
| critical | **Password spray against the sign-in service** | Many accounts are tried with common passwords. See the source address in the log lines; if it comes from inside, a computer is infected. |
| critical | **The passkey for {user} may have been copied** | Remove the passkey and let the user create a new one. |
| critical | **Someone tried to delete or overwrite backup** | Attackers destroy the backup before they encrypt. Find the machine in the log line and disconnect it from the network. |
| critical | **The backup of {workload} has unusually many changed files** | Looks like ransomware. Check the file server's alerts. Do not restore from this backup; choose an earlier point in time. |
| high | **{user} has become an administrator** | Check that it was intentional. Otherwise remove the person from `admins`. |
| high | **The vault denied {client} access to {path}** | A service or program tried to read a secret it has no right to: misconfiguration or a stolen certificate. |
| high | **Many failed sign-ins for {user}** | The account is locked temporarily. Ask the user. |
| high | **Many failed sign-ins on the file server for {user}** | Often an old saved password in Windows. Otherwise guessing. |
| high | **Many failed sign-ins in the directory for {name}** | Wrong password directly against LDAP, from a program or someone on the network. |
| high | **Wrong password for the service account {name}** | The service accounts are only used by EmergencyCompany's services. Someone else is trying to use the account. |
| high | **Many wrong sign-in codes for the conductor** | Someone is trying codes against the conductor's GUI. The code is only shown on the conductor's screen. |
| high | **Many failed sign-ins in socd from {src_ip}** | Someone is guessing the password for socd. |
| high | **A service could not be started on {host}** | See the plan and [Troubleshooting](08-felsokning.md). |
| high | **SSH brute force against {host} from {src_ip}** / **New local user {user} on {host}** | Should not happen on a host. Investigate as an intrusion. |
| high | **The restart of {host} in the maintenance window failed** | The machine didn't come back after the restart on Sunday at 05:00, and maintenance was aborted. Check the machine on site; choose the previous entry in the boot menu if the new one doesn't start. |
| high | **The update of {workload} on {host} failed** | The service got a new image or version in the maintenance window but didn't start. Read the service's log on the Computers page. |
| high | **Deviation from company.yaml: {id}** | The environment differs from the file, for example the firewall or the directory changed behind the conductor's back. See the Deviations page and [The environment as code](09-miljon-som-kod.md#deviations). |
| high | **company.yaml on the USB stick could not be read in** | Fix the file and load it on the Environment page, or answer the plan's questions as usual. |
| high | **The reconciliation against company.yaml ({commit}) failed** | A change in the file could not be carried out, or touched a fixed field. See the Environment page; go back if needed. |
| high | **The backup of {workload} on {host} failed** / **No successful backup of {workload} on {host} in the last day** | See the Backup page: is a backup disk inserted, and does the host answer? The backup can be started from there. |
| high | **No backup disk is inserted in the backup host** / **The backup store denied an unknown client** | Insert a backup disk. An unknown client is a misconfigured machine or someone looking for the backup. |
| medium | **{user} merged a change to the environment ({commit})** | Information that `main` has changed. Check that it was intentional: the proposal is on the Environment page. |
| medium | **A change in the conductor's GUI is not in company.yaml** | Most often a proposal that changes the same thing was merged at the same time, and it won. Redo the GUI change the alert names. |
| medium | **{host} has not had security updates in three days** | Usually internet is missing. Press **Look now** on the Updates page to try again and see why it fails. See also `/var/log/unattended-upgrades/` on the machine. |
| medium | **{user} tried to sign in to the conductor without being an administrator** | Harmless if it was a curious user. |
| medium | **New SSH sign-in: {user}@{host} from {src_ip}** / **Wrong password for sudo on {host}** | Check who was in. |
| medium | **The group {group} was deleted** | Check that it was intentional; the share on the file server disappears too. |
| high | **The web application firewall is stopping many requests from {address}** | Attacks on a web service from that address. If it is one of the company's computers, it may be infected: disconnect it. Block the address from the alert. If it is ordinary work, make an exception on socd's WAF page. |
| high | **{address} was refused by the web application firewall's admin API** | Only socd is to talk to it. Find out what the address is; if it is socd's, run the step Web application firewall again. |
| medium | **{app} shows something that should probably not be reachable** | A page or file in an own app that is usually not meant for everyone. Look at it, and approve the rule that the WAF page suggests. |
| medium | **Many denied Wi-Fi sign-ins from {device}** | A device with an old password, or someone guessing. |
| medium | **RADIUS receives packets with the wrong secret from {client}** | An access point with the wrong secret, or someone pretending to be one. Compare with the vault. |
| medium | **DHCP has no free addresses** | More devices than .100–.249 can serve, or something asking for addresses in a loop. |
| medium | **{user} viewed the service password {path}** | An administrator read a password the installation created. Check that it was intended. |
| medium | **The backup disk {disk} has not been swapped in over two weeks** | Swap to the other disk and take this one out of the building. |
| low | **The user {user} was deleted** / **{user} added the VPN device {device}** | Information. |
| info | **New passkey for {user}** | Expected when someone signs in for the first time. |
