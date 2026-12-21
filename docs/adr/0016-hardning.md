# 16. Härdning av alla maskiner som deployas

Status: beslutad. Claes: alla maskiner som deployas ska vara härdade, och klienter och servrar ska köra CCCP (ComplianceCheckerCrossPlatform) som rapporterar till CCCP Server. Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

EmergencyCompany bygger upp ett företag efter ransomware. Den nya miljön ska inte vara lika lätt att ta sig in i som den gamla. Claes eget verktyg [CCCP](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP) kontrollerar härdningen av Windows, Linux och macOS mot ISO 27002 och CIS, och ska köras på alla maskiner (utrullningen av CCCP och socd-agent beskrivs i en egen ADR). Härdningen ska därför mätas med CCCP: en nyinstallerad maskin ska klara CCCP:s profil `baseline`, och varje avvikelse ska vara känd och motiverad här.

Maskinerna är:

| Maskin | Hur den byggs | Var härdningen ligger |
| --- | --- | --- |
| Dirigent och värdar | USB-imagen (mkosi, Ubuntu 24.04) | `image/` |
| Windows-klienter | Svarsfil och klienthanteringen ([ADR 0008](0008-windows-klienter.md)) | klienthanteringen, `ec-klient` |
| Mac- och Linux-klienter | `install.sh` och klienthanteringen ([ADR 0015](0015-mac-och-linux-klienter.md)) | klienthanteringen, `ec-klient` |

Containrarna på värdarna (tjänsterna) skannas inte av CCCP och härdas genom att de kör med egen rotkatalog och bara `ec-svc` ([ADR 0005](0005-inbyggda-tjanster-utan-registry.md)).

## Beslut

### Mått: CCCP:s profil baseline

- Härdningen följer kontrollerna i CCCP:s `checks/linux`, `checks/os` (Windows) och `checks/macos` på nivån `baseline`, med profilens parametrar (lösenord minst 14 tecken, historik 24, spärr efter 5 försök i 15 minuter, skärmlås efter 15 minuter med mera).
- När CCCP får nya kontroller uppdateras härdningen, inte tvärtom. Avvikelser som är avsiktliga står i tabellen nedan.

### Dirigent och värdar

Allt ligger i imagen, så att maskinen är härdad redan när den startar första gången:

- `image/mkosi.extra/etc/` innehåller filerna: `sysctl.d/60-ec-harda.conf` (ASLR, ptrace, länkskydd, inga ICMP-omdirigeringar, källroutning eller minnesdumpar, loggning av konstiga paket), `modprobe.d/60-ec-harda.conf` (cramfs, freevxfs, hfs, hfsplus, jffs2, dccp, rds, sctp och tipc går inte att ladda), `audit/rules.d/60-ec-harda.rules` (CIS-reglerna för konton, sudo, inloggningar, tid, nätverk, rättigheter, nekad åtkomst, montering, radering, moduler och kommandon som annan användare, bara för inloggade användare så att tjänsterna inte fyller loggen), `security/` (pwquality, faillock, pwhistory, inga minnesdumpar), `sudoers.d/60-ec-harda`, beständig journal, NTP-reserv, `profile.d` (inaktiva skal loggas ut efter 15 minuter), Podman kräver fullständiga avbildsnamn och en inloggningsbanner som inte avslöjar operativsystemet.
- `/usr/lib/emergencycompany/harda` körs när imagen byggs och ändrar paketens egna filer: `login.defs`, `useradd`, `pam_wheel` för `su`, PAM-profilerna för lösenordskvalitet, historik och spärr (`pam-auth-update`), behörigheter på kontofiler, `auditd.conf` och tjänster som inte behövs.
- Imagen får paketen `auditd`, `sudo`, `libpam-pwquality` och `nftables`. dpkg:s databas behålls (`CleanPackageMetadata=auto`) så att CCCP och SBOM:er ser vilka paket som finns.
- AppArmor (paketet `apparmor`) laddar Ubuntus profiler vid start. Podman ger då varje container profilen `containers-default` och libvirt ger varje VM en egen profil, som på en vanlig Ubuntu-server. Paketet slår också på `kernel.apparmor_restrict_unprivileged_userns`, så bara program med en profil som tillåter `userns` får skapa egna user namespaces. Kioskens MiniBrowser behöver det för WebKits sandlåda och får därför profilen `/etc/apparmor.d/ec-kiosk`, som Ubuntus profil för epiphany. Skulle en tjänst stoppas av AppArmor syns det som `apparmor="DENIED"` i journalen och i socd.
- Installationsprogrammet monterar `/dev/shm` med `nosuid,nodev,noexec`.
- Dirigenten får en egen brandvägg (`ec-brandvagg.service`, `brandvagg-dirigent.nft`): allt in nekas utom GUI:t (TCP 8080), värdarnas parningsannonser (UDP 7445), DHCP-svar och ICMP. Dirigenten ansluter själv till värdarna och socd, så svaren släpps in som etablerad trafik.
- Värdarna får en egen brandvägg som värdagenten sköter (`internal/hostfw`, tabellen `inet ec_vard`), eftersom portarna beror på vilka tjänster planen lägger på värden. Allt in nekas utom värdagentens API (TCP 7443), svar, ICMP, DHCP-svar, trafik från containrarnas egna nät (`podman*`) och de portar som varje arbetslast med `HostNetwork` anger i `Workload.Inbound`. Portarna öppnas innan tjänsten startar och stängs när den tas bort, och sparas i `brandvagg.json` så att de laddas igen när värden startar om. Brandväggen laddas först efter parningen. Trafik som routas eller bryggas (internet för klienterna, VM:ar på `br0`, publicerade containerportar) går genom forward och påverkas inte; gränsen mot internet sköter routerns brandväggstjänst i sina egna tabeller. En arbetslast med `HostNetwork` som saknar `Inbound` gör att brandväggen står öppen, så att en ny tjänst inte slutar fungera tyst; ett test i `cmd/dirigent` ser till att alla dirigentens arbetslaster anger portar. Tjänster som körde innan värden fick brandväggen räknas också dit tills dirigenten har deployat om dem.

### Windows-klienter

Klienthanteringen får en inbyggd härdning som gäller alla Windows-klienter och som administratören inte behöver ställa in. Den levereras som ett PowerShell-skript i instruktionerna, med SHA-256, och klientagenten kör det som SYSTEM när det ändras och en gång per dygn, så att lokala ändringar rättas till. Skriptet använder SID:er och GUID:er i stället för namn, eftersom Windows kan vara på svenska. Det ställer in:

- Kontopolicyn och användarrättigheterna med `secedit` (lösenord, spärr, gästkontot, felsökning och drivrutiner bara för administratörer).
- Avancerad granskning med `auditpol`, loggstorlekar med `wevtutil`, PowerShell-loggning och kommandoraden i processhändelser.
- Registervärdena i baseline: LSA-skydd, NTLMv2, inga LM-hashar, WDigest av, SMB-signering, SMBv1, LLMNR, UAC, RDP med NLA, WinRM utan Basic, AutoRun, SmartScreen, Schannel utan SSL och RC4, Point and Print, telemetri och virtualiseringsbaserat skydd (Credential Guard och HVCI).
- Windows-brandväggen i alla profiler med inkommande nekat, Defender (molnskydd, PUA, nätverksskydd, skript och nedladdningar) och borttagna funktioner (SMBv1, PowerShell 2.0, Telnet och TFTP).
- Fjärregistret stängs av, och TLS 1.0 och 1.1 stängs av i Schannel.

Skripten ligger i `internal/services/klient/harda`. Resultatet (när skriptet senast kördes och eventuellt fel) rapporteras vid incheckningen och visas i kolumnen *Härdad* på sidan Datorer.

### Administratörskonto och BitLocker på Windows

Klienthanteringen fungerar som LAPS och som förvaring av BitLocker-nycklar, eftersom Samba AD inte klarar något av det:

- Agenten skapar det lokala kontot `ec-admin` i gruppen Administratörer (SID S-1-5-32-544) med ett slumpat lösenord på 24 tecken som är unikt per dator och byts var 30:e dag. Lösenordet lämnas till klienthanteringen över ömsesidig TLS innan det sätts. När kontot finns stängs den inbyggda administratören (RID 500) av.
- Agenten lägger till en återställningsnyckel på systemdisken, lämnar den till klienthanteringen och slår först därefter på BitLocker med TPM (XTS-AES 256, bara använt utrymme). En dator utan TPM visas som "ingen TPM".
- Klienthanteringen sparar hemligheterna per dator, med det föregående lösenordet kvar om datorn inte hann byta. De syns inte i listan över datorer, utan visas med knappen *Visa* på sidan Datorer, och varje visning loggas till socd. De ingår i klienthanteringens nattliga backup ([ADR 0014](0014-backup.md)).

### Mac- och Linux-klienter

Samma mekanism som för Windows, med ett `sh`-skript per plattform. På Linux samma inställningar som för dirigent och värdar (ett test i `internal/services/klient/harda` ser till att kärninställningarna är desamma), plus `ufw` eller `firewalld` med inkommande nekat, skärmlås i GNOME, ingen automatisk inloggning och SSH-inställningar om SSH-servern finns. Skriptet fungerar på Debian- och Ubuntu-familjen och Fedora/RHEL. På Mac: brandvägg med smygläge, Gatekeeper, automatiska uppdateringar, skärmlås, inga lösenordstips, inloggningstext, lösenordspolicy med `pwpolicy` och avstängd fildelning och fjärrhantering. FileVault slås inte på av skriptet eftersom det kräver användarens lösenord; det görs med profilen ([ADR 0015](0015-mac-och-linux-klienter.md)) och visas som avvikelse tills dess.

### Kända avvikelser från baseline

| Kontroll | Maskin | Varför | Vad som gäller |
| --- | --- | --- | --- |
| WC-LNX-NET-001 IPv4-forwarding | Värdar | Routervärden och värdar med containrar eller VM:ar måste vidarebefordra trafik | Gränsen mot internet skyddas av brandväggstjänsten ([ADR 0006](0006-varden-ar-router.md)) |
| WC-LNX-LOG-022 central loggning | Dirigent, värdar | Loggarna skickas till socd av dirigenten och värdagenten själva och av socd-agent ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)), som CCCP inte känner igen | CCCP bör känna igen socd-agent; tas upp med CCCP |
| WC-LNX-MAL-002/003 EDR och filintegritet | Dirigent, värdar | Ingen EDR ingår. Filintegriteten för programmen ges av att imagen byggs om från USB-minnet | socd larmar på misstänkt beteende |
| WC-LNX-UPD-002/003 uppdateringar | Dirigent, värdar | Imagen har ingen apt; maskinerna uppdateras med en ny USB-image | Ny image byggs vid säkerhetsuppdateringar |
| WC-LNX-KRN-012 Secure Boot | Dirigent, värdar | Imagen är inte signerad | Känd begränsning i `image/README.md` |
| WC-SYS-013 utskriftshanteraren | Windows | Användarna kan behöva skriva ut, och skrivarservice ingår inte i planen än | Point and Print-skydden är på |
| WC-AUTH-007, WC-MAL-025, WC-PLT-002 VBS | Windows-VM:ar | Kräver nästlad virtualisering på värden | Gäller fysiska datorer |
| WC-AUTH-009 LAPS | Windows | CCCP letar efter Windows LAPS-policyn. Samba AD har inte LAPS-schemat, så klienthanteringen gör samma sak själv (se nedan) | Unikt lösenord per dator som byts var 30:e dag |
| WC-LNX-SSH-018 SSH-åtkomst per grupp | Linux-klienter | Vilka som får logga in med SSH beror på vem som använder datorn | Sätts av den som slår på SSH |
| WC-LNX-SVC-008 CUPS | Linux-klienter | Användarna skriver ut | Skrivardelning och avahi stängs av |

## Konsekvenser

- Härdningen är en del av imagen och klienthanteringen, inte ett eget steg i planen. Den kan inte glömmas bort och syns i CCCP Server.
- Lokala konton på dirigent och värdar spärras i 15 minuter efter fem felaktiga försök. Konsolen används sällan, men en tekniker som skriver fel lösenord får vänta.
- Ett inaktivt skal på konsolen loggas ut efter 15 minuter.
- Dirigentens GUI nås bara på port 8080. Nya tjänster på dirigenten måste öppnas i `brandvagg-dirigent.nft`.
- Granskningsreglerna ökar mängden loggar något. De gäller bara inloggade användare.
- Härdningen kan inte provas helt i CI. Linux-delen provas genom att köra CCCP mot en Ubuntu 24.04-container med samma filer; kärn- och tjänstekontrollerna provas med `make image-test`. Windows- och Mac-delen provas på riktiga maskiner.
