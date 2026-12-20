# 14. Backup som en angripare inte kan radera

Status: föreslagen. Antagandena nedan är gjorda av Claude. Var backuperna ska ligga är en fråga till Claes; förslaget utgår från en backupvärd i huset plus en låst kopia i molnet.

## Sammanhang

EmergencyCompany bygger upp ett företag efter ransomware. Den nya miljön får inte hamna i samma läge igen: en angripare som tar sig in börjar med att radera eller kryptera backuperna, och först därefter krypterar den resten. Backupen måste därför klara att en angripare har full kontroll över en värd, dirigenten eller ett administratörskonto.

Det som går att bygga om från USB-minnet (programmen, konfigurationen som dirigenten skriver) behöver ingen backup. Det som inte går att bygga om är data och identiteter:

| Vad | Var | Hur ofta | Anmärkning |
| --- | --- | --- | --- |
| Dirigentens tillstånd | `/var/lib/emergencycompany/dirigent` (plan, svar, `hemligheter.json`, företagets CA-certifikat) | varje timme och efter varje planändring | Utan det kan inget annat återställas automatiskt |
| PKI | `pki` `/data` | varje timme | CA-nyckeln. Krypteras extra (se nedan) |
| Katalogen | `ldap` `/data` | varje timme | Användare, grupper, NT-hashar |
| Identitetstjänsten | `idp` `/data` | varje timme | Passkeys och signeringsnycklar. Utan den måste alla registrera om sina passkeys |
| Valvet | `valv` `/data` | varje timme | Redan krypterat av valvet |
| VPN | `vpn` `/data` | varje timme | Serverns nyckel och enheternas publika nycklar |
| Mattermost | Postgres via `pg_dump`, filerna i `mattermost` `/data` | varje timme | Dumpen tas i stället för databasfilerna så att den alltid är hel |
| Filservern | `filserver` `/data` | varje timme | Mest data. Ändras mest vid en attack |
| Samba AD | `sambaad` `/data` via `samba-tool domain backup offline` | varje natt | Datorkonton och GPO:er. Användarna kommer ändå från katalogen |
| Klienthanteringen | `klient` `/data` | varje natt | Klienternas nycklar och policyer |
| socd | `socd` `/data` | varje natt | Loggarna behövs för att utreda en attack i efterhand |

DHCP-leases och Windows-media (`windeploy`, `/var/lib/emergencycompany/media`) tas inte med; de återskapas.

## Beslut

### Verktyg

- Backupen görs med **restic** och tas emot av **rest-server**. Båda är Go-program med öppen källkod som följer med på USB-minnet, som Mattermost och Samba (ADR 0005). restic krypterar allt hos avsändaren och deduplicerar, så timvisa backuper av filservern tar bara upp det som ändrats.
- Ett enda restic-förråd per mål, så att samma fil på två värdar bara lagras en gång.

### Var backupen ligger

1. **Backuplagret** är en egen värd, helst en egen fysisk maskin med egen disk, som installeras från USB-minnet som värd och får rollen backup i GUI:t. Den kör `ec-svc backuplager`, som är rest-server i läget `--append-only`: värdarna kan lägga till nya backuper men aldrig ändra eller radera gamla. Backuplagret har en egen adress (`backup.<domän>`), tar bara emot HTTPS med klientcertifikat från företagets CA, och brandväggen släpper bara in port 443 från värdarna och dirigenten. Det har inget SSH och ingen inloggning via katalogen eller identitetstjänsten.
2. **Molnkopian** är en S3-hink med **Object Lock i compliance-läge** och 30 dagars låsning (tillval, som M365). Backuplagret kopierar dit varje natt med `restic copy`. Inte ens den som har hinkens nycklar kan radera låsta objekt innan tiden gått ut. Teknikern anger hinkens adress och nycklar som en fråga; hinken skapas av en människa, eftersom Object Lock bara kan slås på när hinken skapas.

### Vem som kan radera

- Bara backuplagret självt rensar gamla backuper (`restic forget --prune`), en gång i veckan, med en nyckel som bara finns på backuplagret. Ingen annan maskin kan be om en rensning.
- Behåll: 48 timvisa, 14 dagliga, 8 veckovisa och 12 månadsvisa. Molnkopian behålls i 90 dagar.
- Om backuplagret tas över kan angriparen radera det lokala förrådet, men inte molnkopian. Om molnet tas över finns det lokala. Båda behövs för att förlora allt.

### Nycklar

- Förrådets lösenord skapas av dirigenten och visas **en gång** som en **återställningsnyckel** (24 ord) som teknikern skriver ut och lämnar till företagets ledning, tillsammans med exportpaketets lösenfras. Den finns också i valvet under `delat/backup`, men valvet finns ju i backupen, så den utskrivna nyckeln är den som räknas.
- PKI:ns CA-nyckel krypteras dessutom med återställningsnyckeln innan den läggs i backupen, så att en angripare som får läsa förrådet (men inte har nyckeln) ändå inte kan utfärda certifikat.

### Hur en backup tas

- Dirigenten schemalägger. Varje timme ber den varje värd (`POST /v1/backup` i värdagentens API) ta backup av sina arbetslaster enligt tabellen. Värdagenten kör restic mot backuplagret med värdens eget klientcertifikat.
- För att datan ska vara hel pausas containern (`podman pause`) medan katalogen läses in i en ögonblicksbild, några sekunder för de små tjänsterna. Postgres och Samba AD använder sina egna verktyg i stället och pausas inte. Filservern pausas inte; den läses som den är.
- Varje backup märks med värd, arbetslast och dirigentens planversion, så att en återställning vet vilken konfiguration datan hör till.

### Övervakning

- Varje backup loggas till socd (`backup klar`, `backup misslyckades`, antal ändrade filer och byte). Nya grundregler larmar när:
  - en arbetslast inte haft en lyckad backup på 26 timmar,
  - en backup av filservern har ovanligt många ändrade filer jämfört med de senaste veckan (kryptering i full gång),
  - backuplagret får en begäran om att radera eller skriva över (det nekas alltid, men det betyder att någon försöker).
- GUI:t får en sida **Backup** med senaste lyckade backup per arbetslast, storleken och molnkopians status.

### Återställning

- **Prov varje vecka:** backuplagret kör `restic check --read-data-subset=5%` och återställer katalogens senaste backup till en tillfällig katalog och kontrollerar att den går att läsa. Resultatet loggas och syns i GUI:t.
- **Enstaka filer:** GUI:t kan återställa en mapp på filservern från en vald tidpunkt till en ny mapp (`återställt-<datum>`) i samma utdelning, så att inget skrivs över.
- **En hel tjänst:** GUI:t kan återställa en arbetslasts `/data` från en vald tidpunkt. Arbetslasten stoppas, datan byts ut och den startas igen.
- **Hela företaget:** när dirigenten installeras från USB-minnet kan teknikern välja **Återställ från backup** i stället för att börja från blankt papper. Dirigenten frågar efter backuplagret eller molnhinken och återställningsnyckeln, väljer tidpunkt (förslaget är den senaste backupen *före* första larmet i socd), läser tillbaka sitt eget tillstånd och kör sedan planen som vanligt, men varje steg med `Data: true` får sin `/data` återställd innan containern startar. Det blir samma planmotor som vid en nyinstallation, med samma progress och frågor.

## Konsekvenser

- Företaget behöver en maskin till, med disk för ungefär tre gånger datamängden. Utan backuplager kan man köra bara mot molnet, men då går återställningen i internetlinjens takt.
- Molnhinken kostar pengar och kräver ett konto hos en leverantör med S3 Object Lock. Förslaget är att teknikern väljer leverantör; inget i koden är bundet till en.
- Återställningsnyckeln är en enda punkt där allt kan gå förlorat. Utan den går ingen backup att läsa. Det är priset för att en angripare med förrådet inte kan läsa det.
- `podman pause` ger några sekunders paus i katalogen och identitetstjänsten varje timme. Om det märks byter vi till att tjänsterna själva skriver en ögonblicksbild.
- restic hanterar Object Lock genom att hinkens standardlåsning gäller nya objekt; att låsfiler inte kan raderas ger varningar som kopieringen måste tåla. Det provas i integrationstestet mot MinIO med Object Lock.
- Klienternas egna filer (Windows-datorernas skrivbord) ingår inte. Användarna ska spara på filservern eller i M365. M365-data säkerhetskopieras inte av EmergencyCompany.
