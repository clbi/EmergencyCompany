# 14. Backup som en angripare inte kan radera

Status: beslutad. Claes: backup en gång per dygn, till USB-diskar och valbart till S3. Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

EmergencyCompany bygger upp ett företag efter ransomware. Den nya miljön får inte hamna i samma läge igen: en angripare som tar sig in börjar med att radera eller kryptera backuperna, och först därefter krypterar den resten. Backupen måste därför klara att en angripare har full kontroll över en värd, dirigenten eller ett administratörskonto.

Det som går att bygga om från USB-minnet (programmen, konfigurationen som dirigenten skriver) behöver ingen backup. Det som inte går att bygga om är data och identiteter:

| Vad | Var | Hur ofta | Anmärkning |
| --- | --- | --- | --- |
| Dirigentens tillstånd | `/var/lib/emergencycompany/dirigent` (plan, svar, `hemligheter.json`, företagets CA-certifikat) | varje natt och efter varje planändring | Utan det kan inget annat återställas automatiskt |
| PKI | `pki` `/data` | varje natt | CA-nyckeln. Krypteras extra (se nedan) |
| Katalogen | `ldap` `/data` | varje natt | Användare, grupper, NT-hashar |
| Identitetstjänsten | `idp` `/data` | varje natt | Passkeys och signeringsnycklar. Utan den måste alla registrera om sina passkeys |
| Valvet | `valv` `/data` | varje natt | Redan krypterat av valvet |
| VPN | `vpn` `/data` | varje natt | Serverns nyckel och enheternas publika nycklar |
| Mattermost | Postgres via `pg_dump`, filerna i `mattermost` `/data` | varje natt | Dumpen tas i stället för databasfilerna så att den alltid är hel |
| Filservern | `filserver` `/data` | varje natt | Mest data. Ändras mest vid en attack |
| Samba AD | `sambaad` `/data` via `samba-tool domain backup offline` | varje natt | Datorkonton och GPO:er. Användarna kommer ändå från katalogen |
| Klienthanteringen | `klient` `/data` | varje natt | Klienternas nycklar och policyer |
| socd | `socd` `/data` | varje natt | Loggarna behövs för att utreda en attack i efterhand |

DHCP-leases och Windows-media (`windeploy`, `/var/lib/emergencycompany/media`) tas inte med; de återskapas.

## Beslut

### Verktyg

- Backupen görs med **restic** och tas emot av **rest-server**. Båda är Go-program med öppen källkod som följer med på USB-minnet, som Mattermost och Samba (ADR 0005). restic krypterar allt hos avsändaren och deduplicerar, så de dagliga backuperna tar bara upp det som ändrats.

### Var backupen ligger

1. **Backupdiskar.** Företaget har minst två USB-diskar som turas om. En sitter i **backupvärden**, den andra förvaras utanför huset. En disk som inte sitter i någon maskin kan ingen angripare nå, och det är det som gör backupen säker. Backupvärden är routervärden, där alla tjänster körs (ADR 0006); disken sätts i den. Värden monterar ett filsystem med etiketten `EC-BACKUP-<n>` på `/run/emergencycompany/backupdisk` (udev-regel och `ec-backupdisk@.service` i imagen), och monteringen sprids in i backuplagrets container. En ny disk förbereds i GUI:t: dirigenten frågar innan den formaterar, ger disken etiketten `EC-BACKUP-<n>` och skapar ett restic-förråd på den. Varje disk är ett eget förråd med samma återställningsnyckel.
2. **Backuplagret** är `ec-svc backuplager` på backupvärden: rest-server i läget `--append-only` med förrådet på den disk som sitter i. Värdarna kan lägga till nya backuper men aldrig ändra eller radera gamla. Det har en egen adress (`backup.<domän>`, nästa i raden efter `filer`) och tar bara emot HTTPS med klientcertifikat från företagets CA, och bara från dirigenten och värdarna (samma namn som deras certifikat för socd). Försök att radera loggas som `nekad radering av backup`. `GET /v1/status` visar vilken disk som sitter i. En disk räknas som förberedd när `ec-backupdisk.json` (etikett och datum) finns i roten. Om ingen förberedd disk sitter i svarar det 503, och backupen loggas som misslyckad. Byten loggas som `backupdisk isatt` och `backupdisk urtagen`.
3. **Byte av disk.** GUI:t påminner en gång i veckan om att byta disk. Teknikern eller någon hos företaget kopplar ur disken, tar med den hem och sätter i den andra. Backuplagret känner igen disken på etiketten och fortsätter. Den första backupen på en disk som varit borta tar lite längre tid, eftersom allt som ändrats sedan dess kommer med.
4. **Molnkopia (tillval).** En S3-hink med **Object Lock i compliance-läge** och 30 dagars låsning. Backuplagret kopierar dit varje natt efter backupen med `restic copy`. Inte ens den som har hinkens nycklar kan radera låsta objekt innan tiden gått ut. Teknikern anger hinkens adress och nycklar som en fråga; hinken skapas av en människa, eftersom Object Lock bara kan slås på när hinken skapas.

### Vem som kan radera

- Bara backuplagret självt rensar gamla backuper (`restic forget --prune`, en grupp per värd och arbetslast), söndagar klockan 03.00, på den disk som sitter i. Lösenordet får det som `restic-password` från dirigenten. Ingen annan maskin kan be om en rensning.
- Behåll: 14 dagliga, 8 veckovisa och 12 månadsvisa. Molnkopian behålls i 90 dagar.
- En angripare som tar över backupvärden kan förstöra disken som sitter i, men inte den som ligger hemma eller molnkopian.

### Nycklar

- Förrådens lösenord skapas av dirigenten och visas **en gång** som en **återställningsnyckel** (24 ord ur en lista med 256 svenska ord utan å, ä och ö, alltså 192 bitar; steget *Backup: återställningsnyckel* väntar tills teknikern bekräftat att den är utskriven) som teknikern skriver ut och lämnar till företagets ledning, tillsammans med exportpaketets lösenfras. Den finns också i valvet under `delat/backup`, men valvet finns ju i backupen, så den utskrivna nyckeln är den som räknas.
- PKI:ns CA-nyckel krypteras dessutom med återställningsnyckeln innan den läggs i backupen, så att en angripare som får läsa förrådet (men inte har nyckeln) ändå inte kan utfärda certifikat.

### Hur en backup tas

- Dirigenten schemalägger, klockan 01.00 varje natt (går att ändra på sidan Backup, men inte till 02.00–03.59 då backupvärden rensar och provar förrådet), och tar dessutom backup av sitt eget tillstånd efter varje planändring. Den ber varje värd (`POST /v1/backup` i värdagentens API) ta backup av sina arbetslaster enligt tabellen. Värdagenten kör restic mot backuplagret med värdens eget klientcertifikat. Man kan också starta en backup direkt från GUI:t.
- För att datan ska vara hel pausas containern (`podman pause`) medan katalogen läses, några sekunder för de små tjänsterna. Postgres och Samba AD använder sina egna verktyg i stället och pausas inte. Filservern pausas inte; den läses som den är.
- Varje backup märks med värd, arbetslast och dirigentens planversion, så att en återställning vet vilken konfiguration datan hör till.

### Övervakning

- Varje backup loggas till socd (`backup klar`, `backup misslyckades`, antal ändrade filer och byte). Nya grundregler larmar när:
  - en arbetslast inte haft en lyckad backup på 26 timmar,
  - samma backupdisk suttit i mer än 14 dagar (ingen disk ligger utanför huset),
  - en backup av filservern har ovanligt många ändrade filer jämfört med de senaste veckan (kryptering i full gång),
  - backuplagret får en begäran om att radera eller skriva över (det nekas alltid, men det betyder att någon försöker).
- socd kan bara larma på enstaka loggrader, inte på att något *saknas* eller jämföra med förra veckan. Därför håller dirigenten läget (`internal/backupstatus`), räknar ut sena backuper, en disk som suttit i för länge och ovanligt många ändrade filer, och loggar det (`ingen lyckad backup`, `samma backupdisk har suttit i länge`, `ovanligt många ändrade filer i backup`). Grundreglerna i `rules/backup.yml` gör larm av de raderna och av värdagentens och backuplagrets egna.
- GUI:t får en sida **Backup** med senaste lyckade backup per arbetslast, vilken disk som sitter i och när den byttes, storleken och molnkopians status. Där förbereds också nya diskar.

### Återställning

- **Prov varje vecka:** backuplagret kör, på disken som sitter i, `restic check --read-data-subset=5%` och återställer katalogens senaste backup till en tillfällig katalog och kontrollerar att den går att läsa. Resultatet loggas och syns i GUI:t.
- **Enstaka filer:** GUI:t kan återställa en mapp på filservern från en vald tidpunkt till en ny mapp (`återställt-<datum>`) i samma utdelning, så att inget skrivs över.
- **En hel tjänst:** GUI:t kan återställa en arbetslasts `/data` från en vald tidpunkt. Arbetslasten stoppas, datan byts ut och den startas igen.
- **Hela företaget:** planens första fråga är *Börja från blankt papper* eller *Återställ från backup*. Vid återställning sätter teknikern i den senaste backupdisken i dirigenten, skriver återställningsnyckeln och väljer vilken natts backup som ska läsas tillbaka (den senaste är förvald; har angriparen varit inne en tid väljer man en från före första larmet i socd). Dirigenten läser tillbaka sitt tillstånd (hemligheter, företagets CA, katalogens inställningar, M365, sin egen CA och svaren på planens frågor, men inte de gamla värdarna eller nätverkskortsvalen), skriver `aterstallning.json` och startar om. Sedan körs planen som vanligt: värdarna paras och varje arbetslast med `Data: true` får sin `/data` återställd från samma natts backup innan den startar (Postgres läses in med `psql` när databasen kör). Under tiden delar dirigenten ut backupdisken till värdarna på port 7445, med sin egen CA och ett kortlivat klientcertifikat per värd. Samba AD läses tillbaka med `samba-tool domain backup restore` när containern startar (backupen läggs i `/data/aterstall`). Samba vägrar återanvända domänkontrollantens namn, så `dc1` blir `dc2`; datorerna hittar den ändå via domänens DNS. En dator som bytt sitt datorlösenord efter backupen måste anslutas om. Synken från katalogen börjar om, så användare som lagts till efter backupen kommer med. Finns ingen backupdisk kvar väljer teknikern *Molnkopian i S3-hinken*, kopplar tills vidare dirigenten till ett nät med internet och anger hinken och en nyckel som får läsa den. Dirigenten kopierar den valda nattens backuper (`restic copy`) till `molnkopia/` i sitt tillstånd, ber teknikern koppla tillbaka den till det nya nätet och delar sedan ut kopian till värdarna precis som en backupdisk; värdarna når inte internet förrän brandväggen är uppe. Dirigenten behöver plats för en natts data. Kopian tas bort när alla tjänster är återställda, eller senast när den första nattliga backupen startar.
- **Enstaka mappar och tjänster** återställs från sidan Backup (`POST /v1/restore` i värdagentens API). En mapp hamnar i `återställt-<datum>` bredvid originalet; en hel tjänst stoppas, dess data sparas undan som `data.fore-aterstallning-<datum>` och ersätts. För Samba AD sparas bara domänen undan (`samba.fore-aterstallning-<datum>`); utdelningarna rörs inte.

## Konsekvenser

- Företaget förlorar som mest ett dygns data. Den som vill ha tätare backup av filservern kan ändra schemat; inget i lösningen hindrar det.
- Säkerheten hänger på att diskarna faktiskt byts. Därför påminner GUI:t och socd larmar när samma disk suttit i för länge. Utan byte och utan molnkopia skyddar backupen mot misstag men inte mot en angripare.
- Diskarna behöver rymma ungefär tre gånger datamängden.
- Molnhinken kostar pengar och kräver ett konto hos en leverantör med S3 Object Lock. Teknikern väljer leverantör; inget i koden är bundet till en.
- Återställningsnyckeln är en enda punkt där allt kan gå förlorat. Utan den går ingen backup att läsa. Det är priset för att en angripare med en disk inte kan läsa den.
- `podman pause` ger några sekunders paus i katalogen och identitetstjänsten varje natt.
- restic hanterar Object Lock genom att hinkens standardlåsning gäller nya objekt; att låsfiler inte kan raderas ger varningar som kopieringen måste tåla. Det provas i integrationstestet mot MinIO med Object Lock.
- Klienternas egna filer (Windows-datorernas skrivbord) ingår inte. Användarna ska spara på filservern eller i M365. M365-data säkerhetskopieras inte av EmergencyCompany.
