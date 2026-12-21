# Plan

Varje fas avslutas med något som går att demonstrera från början till slut. Begreppen finns i [CONTEXT.md](../CONTEXT.md) och besluten i [docs/adr/](adr/).

## Fas 1: Grund

En bootbar USB-image där man väljer roll (dirigent eller värd) vid installation. Värdagenten kör containrar och VM:ar på uppdrag av dirigenten. Dirigenten har en planmotor med steg, beroenden och frågor, och ett webb-GUI som visar progress och ställer frågor. Alla komponenter loggar från start i ett format som socd kan ta emot.

**Demo:** boota dirigent och värd i QEMU från samma image, para ihop dem och låt dirigenten deploya en testcontainer på värden medan GUI:t visar progress och ställer en fråga.

## Fas 2: Nätverk och katalog

Egna Go-tjänster för brandvägg och router, DNS, DHCP och NTP. LDAP-katalog med användaradministration i GUI:t och CSV-import.

**Demo:** en klient i det nya nätet får adress via DHCP, slår upp namn via DNS, når internet genom brandväggen och kan autentisera mot LDAP.

**Klar.** Den första värden blir router (se [ADR 0006](adr/0006-varden-ar-router.md)). Demon körs med `sudo python3 scripts/demo-fas2.py`.

## Fas 3: Identitet och säkerhet

Intern PKI (certifikatutfärdare), identitetstjänst med passkeys (OIDC och SAML), RADIUS för Wi-Fi, hemlighetsvalv, VPN baserad på WireGuard, deploy av socd och Mattermost med inloggning via identitetstjänsten, och CCCP-servern som tar emot granskningsrapporter från alla maskiner ([ADR 0017](adr/0017-cccp.md)).

**Demo:** en användare registrerar en passkey, loggar in i Mattermost med den, ansluter till Wi-Fi med sitt konto och kopplar upp via VPN.

## Fas 4: Klienter och samarbete

Deploy av Windows-maskiner (VM:ar och fysiska via nätverksboot) med Windows-anslutning till Entra ID eller Samba AD, egen klienthantering för uppdateringar och policyer (även för Mac och Linux), filserver, och M365 som tillval (tenanten skapas manuellt, resten konfigureras via Graph API).

Besluten för Windows står i [ADR 0008](adr/0008-windows-klienter.md) och för M365 i [ADR 0010](adr/0010-m365-som-tillval.md) och [ADR 0011](adr/0011-m365-inloggning-med-passkey.md) (inloggning med passkey). Filservern beskrivs i [ADR 0013](adr/0013-filserver.md), och Mac- och Linux-datorerna i [ADR 0015](adr/0015-mac-och-linux-klienter.md).

**Demo:** en Windows-maskin installeras automatiskt, ansluts enligt valet, får sina uppdateringar och når filservern med användarens inloggning.

## Fas 5: Backup

Backup som en angripare inte kan radera ([ADR 0014](adr/0014-backup.md)): USB-diskar som turas om och ett backuplager som bara tar emot nya backuper, en valbar låst kopia i S3, dagliga backuper av allt som inte går att bygga om, larm i socd, och återställning av en fil, en tjänst eller hela företaget från USB-minnet.

1. Backuplager: `ec-svc backuplager` (rest-server, bara tillägg) på backupvärden med förrådet på USB-disken som sitter i, med certifikat, brandvägg och DNS.
2. Värdagenten tar backup av sina arbetslaster med restic på uppdrag av dirigenten, med paus, `pg_dump` och `samba-tool`.
3. Dirigenten schemalägger, skapar återställningsnyckeln och tar backup av sitt eget tillstånd.
4. Rensning och veckovist återställningsprov på backuplagret.
5. Molnkopia till S3 med Object Lock (tillval).
6. Larm i socd och sidan Backup i GUI:t, med diskbyte och nya diskar.
7. Återställning av filer och enstaka tjänster från GUI:t.
8. Återställ hela företaget från backup vid installation av dirigenten.

**Demo:** företaget körs med backup, en "angripare" på en värd krypterar filservern och försöker radera backuperna, socd larmar, raderingen nekas, och en ny dirigent från USB-minnet återställer hela företaget till tiden före attacken.

## Fas 6: Miljön som kod

Hela den önskade miljön beskrivs i `foretaget.yaml` i miljörepot, som ligger på en egen git-server (Forgejo på `git.<domän>`) ([ADR 0022](adr/0022-miljon-som-kod.md)). Ändringar i GUI:t blir commits, och andra kan ändra via pull requests som dirigenten provar. När `main` ändras stämmer dirigenten av och kör om de steg som påverkas. Avvikelser larmas i socd, och en administratör rättar dem med ett klick.

1. (#149) Företagsbeskrivningen: schema, `foretaget.yaml` skrivs från dirigentens tillstånd och varje ändring i GUI:t blir en commit i ett lokalt repo.
2. (#150) Avstämning: dirigenten läser filen, stegen deklarerar vad de läser och ändringar i filen kör om de steg som påverkas.
3. (#151) Git-servern på `git.<domän>` med inloggning via identitetstjänsten, skyddad `main` och webhook till dirigenten.
4. (#152) Granskning av pull requests med commit-status och vad som körs om.
5. (#153) Avvikelser: kontroller per steg, sidan Avvikelser med Rätta och Ta in i repot, och larm i socd.
6. (#154) Bygga om från `foretaget.yaml` vid installation, med ett fall i testet av hela återställningen.

**Demo:** en kollega lägger till en användare och en DNS-post i en pull request, dirigenten visar vad som körs om, och efter merge finns båda. Någon lägger sedan till en brandväggsregel direkt på routervärden. socd larmar, och regeln tas bort med Rätta.

## Härdning

Alla maskiner som deployas är härdade enligt [ADR 0016](adr/0016-hardning.md) och mäts med CCCP:s profil `baseline`: dirigent och värdar redan i USB-imagen, Windows-, Mac- och Linux-klienter med ett härdningsskript från klienthanteringen.

## Utanför planen tills vidare

- Skrivarservice
