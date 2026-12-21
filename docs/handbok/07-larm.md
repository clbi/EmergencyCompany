# 7. Alerts in socd

socd ([ADR 0009](../adr/0009-socd-tar-emot-alla-loggar.md)) receives logs from the conductor, the hosts, all services and the Windows computers, and raises alerts according to the base rules in `internal/services/socd/rules/`. The web interface is at `https://soc.<domain>`; the password is in the vault under *socd (loggar och larm)*. Add a passkey after the first sign-in.

Access points and switches that only support unencrypted syslog send to `soc.<domain>` on UDP 514.

Your own rules go in `/data/rules/` next to the base rules and are left untouched by updates.

## The alerts and what you do

The alerts are in Swedish. Each is given as it appears in socd, followed by its English meaning.

| Severity | Alert | What you do |
|---|---|---|
| critical | **{användare} döper om eller tar bort väldigt många filer på filservern** ({user} is renaming or deleting a very large number of files on the file server) | This is what ransomware looks like. Disable the account under Users right away and disconnect the computer named in the alert's log lines (client) from the network until it has been investigated. |
| critical | **Lösenordsspray mot inloggningstjänsten** (Password spray against the sign-in service) | Many accounts are tried with common passwords. See the source address in the log lines; if it comes from inside, a computer is infected. |
| critical | **Passkey för {användare} kan vara kopierad** (Passkey for {user} may have been copied) | Remove the passkey and let the user create a new one. |
| high | **{användare} har blivit administratör** ({user} has become administrator) | Check that it was intentional. Otherwise remove the person from `admins`. |
| high | **Valvet nekade {klient} åtkomst till {sökväg}** (The vault denied {client} access to {path}) | A service or program tried to read a secret it has no right to: misconfiguration or a stolen certificate. |
| high | **Många misslyckade inloggningar för {användare}** (Many failed sign-ins for {user}) | The account is locked temporarily. Ask the user. |
| high | **Många misslyckade inloggningar på filservern för {användare}** (Many failed sign-ins on the file server for {user}) | Often an old saved password in Windows. Otherwise guessing. |
| high | **Många misslyckade inloggningar i katalogen för {namn}** (Many failed sign-ins in the directory for {name}) | Wrong password directly against LDAP, from a program or someone on the network. |
| high | **Fel lösenord för tjänstekontot {namn}** (Wrong password for the service account {name}) | The service accounts are only used by EmergencyCompany's services. Someone else is trying to use the account. |
| high | **Många fel inloggningskoder till dirigenten** (Many wrong sign-in codes to the conductor) | Someone is trying codes against the conductor's GUI. The code is only shown on the conductor's screen. |
| high | **Många misslyckade inloggningar i socd från {adress}** (Many failed sign-ins in socd from {address}) | Someone is guessing the password for socd. |
| high | **En tjänst kunde inte startas på {värd}** (A service could not be started on {host}) | See the plan and [Troubleshooting](08-felsokning.md). |
| high | **SSH-bruteforce mot {värd}** (SSH brute force against {host}) / **Ny lokal användare på {värd}** (New local user on {host}) | Should not happen on a host. Investigate as an intrusion. |
| high | **Omstarten av {värd} i underhållsfönstret misslyckades** (The restart of {host} in the maintenance window failed) | The machine didn't come back after the restart on Sunday at 05:00, and maintenance was aborted. Check the machine on site; choose the previous entry in the boot menu if the new one doesn't start. |
| high | **Uppdateringen av {tjänst} på {värd} misslyckades** (The update of {service} on {host} failed) | The service got a new image or version in the maintenance window but didn't start. Read the service's log on the Computers page. |
| high | **Avvikelse från foretaget.yaml: {id}** (Deviation from foretaget.yaml: {id}) | The environment differs from the file, for example the firewall or the directory changed behind the conductor's back. See the Deviations page and [The environment as code](09-miljon-som-kod.md#deviations). |
| high | **foretaget.yaml på USB-minnet kunde inte läsas in** (foretaget.yaml on the USB stick could not be loaded) | Fix the file and load it on the Environment page, or answer the plan's questions as usual. |
| high | **Avstämningen mot foretaget.yaml ({commit}) misslyckades** (The reconciliation against foretaget.yaml ({commit}) failed) | A change in the file could not be carried out, or touched a fixed field. See the Environment page; go back if needed. |
| medium | **{användare} ändrade miljön på git-servern ({commit})** ({user} changed the environment on the Git server ({commit})) | Information that `main` has changed. Check that it was intentional. |
| medium | **En ändring i dirigentens GUI krockade med en ändring på git-servern** (A change in the conductor's GUI clashed with a change on the Git server) | The Git server won. Redo the GUI change the alert names. |
| medium | **{värd} har inte fått säkerhetsuppdateringar på tre dygn** ({host} has not received security updates for three days) | Usually internet is missing. See the Computers page and `/var/log/unattended-upgrades/` on the machine. |
| medium | **{användare} försökte logga in i dirigenten utan att vara administratör** ({user} tried to sign in to the conductor without being administrator) | Harmless if it was a curious user. |
| medium | **Ny SSH-inloggning** (New SSH sign-in) / **Fel lösenord till sudo på {värd}** (Wrong sudo password on {host}) | Check who was in. |
| medium | **Gruppen {grupp} togs bort** (The group {group} was removed) | Check that it was intentional; the share on the file server disappears too. |
| medium | **Många nekade Wi-Fi-inloggningar från {enhet}** (Many denied Wi-Fi sign-ins from {device}) | A device with an old password, or someone guessing. |
| medium | **RADIUS får paket med fel hemlighet från {klient}** (RADIUS receives packets with the wrong secret from {client}) | An access point with the wrong secret, or someone pretending to be one. Compare with the vault. |
| medium | **DHCP har inga lediga adresser** (DHCP has no free addresses) | More devices than .100–.249 can serve, or something asking for addresses in a loop. |
| low | **Användaren {användare} togs bort** (The user {user} was removed) / **{användare} lade till VPN-enheten {enhet}** ({user} added the VPN device {device}) | Information. |
| info | **Ny passkey för {användare}** (New passkey for {user}) | Expected when someone signs in for the first time. |
