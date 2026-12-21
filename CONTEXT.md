# EmergencyCompany

Ett bootbart USB-minne som bygger upp ett ransomware-drabbat företags kritiska IT från ett blankt papper, i ett svep, medan en tekniker följer progressen och svarar på frågor i ett grafiskt gränssnitt.

## Ordlista

**Dirigent**
Den maskin som bootats från USB-minnet och installerats i dirigentroll. Kör webb-GUI:t och orkestrerar hela uppbyggnaden. Kör själv inga företagstjänster.
_Undvik_: master, controller, server.

**Värd**
En maskin installerad från samma USB-minne i värdroll. Kör tjänstecontainrar och VM:ar på uppdrag av dirigenten. En installation kan ha flera värdar.
_Undvik_: nod, worker, hypervisor.

**Roll**
Valet som görs vid installation från USB-minnet: dirigent eller värd.

**Värdagent**
Programmet på en värd som tar emot och utför uppdrag från dirigenten.

**Tjänst**
En företagsfunktion som deployas på en värd, till exempel DNS, DHCP, LDAP, brandvägg, identitetstjänst eller Mattermost. Egenbyggda tjänster är små Go-containrar.

**Plan**
Den ordnade mängd steg som dirigenten kör för att bygga upp företagets miljö, med beroenden mellan stegen.

**Steg**
En enskild åtgärd i planen, till exempel "deploya DNS på värd 1". Ett steg har ett tillstånd (väntar, kör, klart, misslyckat, väntar på svar) och rapporterar progress.

**Fråga**
När ett steg behöver information från teknikern pausar det och ställer en fråga i GUI:t, till exempel företagets domännamn eller IP-nät.

**Tekniker**
Personen på plats hos det drabbade företaget som bootar USB-minnet och svarar på frågor.

**Katalog**
LDAP-tjänsten med företagets användare och grupper. Användare läggs in i GUI:t, manuellt eller via CSV-import.

**Identitetstjänst**
Den egna Keycloak-liknande tjänsten som ger alla applikationer gemensam inloggning med passkeys, via OIDC och vid behov SAML. Användarna kommer från katalogen.

**Windows-anslutning**
Valet för hur Windows-maskiner domänansluts: Entra ID (via M365) eller Samba AD.

**socd**
Ett separat projekt (Claes) som tar emot loggar och sköter övervakning. Alla tjänster skickar sina loggar dit.

**CCCP**
Claes granskningsverktyg ComplianceCheckerCrossPlatform (WinCompliance). Varje maskin granskar sig själv varje dygn och skickar rapporten och en SBOM till **CCCP-servern** på `cccp.<domän>`, som visar efterlevnad, sårbarheter och vad som ska patchas först.
_Undvik_: compliance-agent, skanner.

**Windows-media**
Den uppackade Windows-ISO:n på en värd, som både Windows-VM:ar och nätverksinstallation använder. Värden laddar ned den från Microsoft, eller så anger teknikern var ISO:n finns; den ligger inte på USB-minnet.

**Svarsfil**
`autounattend.xml` som dirigenten skriver för varje Windows-installation, så att installationen går utan frågor.

**Release**
En version av USB-imagen på GitHubs releasesida, till exempel `v2026.12.21`, byggd varje natt när koden ändrats och annars varje vecka. Har en signerad **versionsfil** (`manifest.json`). Installationsprogrammet installerar den senaste releasen om den är nyare än USB-minnet och maskinen har internet (ADR 0019).
_Undvik_: build, artefakt.

**Klienthantering**
Den egna tjänsten som håller företagets Windows-, Mac- och Linux-datorer uppdaterade och ger dem policyer, program, företagets CA, Wi-Fi och utdelningar.
_Undvik_: MDM, Intune, SCCM.

**Klientagent**
Programmet `ec-klient` som körs som tjänst på varje klient (Windows-tjänst, launchd på Mac, systemd på Linux) och checkar in hos klienthanteringen.

**Datorns tunnel**
Den VPN-tunnel (WireGuard) som klientagenten håller uppe på varje dator, från start och utanför kontoret, utan att användaren gör något (ADR 0018). Användarnas egna enheter läggs till på VPN-sidan i stället.
_Undvik_: always-on VPN, device tunnel.

**Installationsskript**
`install.sh` från klienthanteringen, som ansluter en Mac eller Linux-dator: det installerar företagets CA och klientagenten. Dirigenten visar kommandot med skriptets kontrollsumma. Windows motsvarighet är `setup.ps1`.

**Mac-profil**
`foretaget.mobileconfig` från klienthanteringen, med företagets CA och Wi-Fi. Användaren godkänner den i Systeminställningar.
_Undvik_: MDM-profil (det finns ingen MDM).

**Härdning**
De säkerhetsinställningar som varje maskin får när den deployas: dirigent och värdar via USB-imagen, klienterna via klienthanteringen. Måttet är att CCCP:s profil `baseline` går igenom, med kända avvikelser i ADR 0016.
_Undvik_: säkerhetsbaslinje, GPO.

**Filserver**
Tjänsten `filserver` på `filer.<domän>` med en utdelning per grupp i katalogen, en gemensam utdelning och hemkataloger. Användarna loggar in med användarnamn och lösenord från katalogen.
_Undvik_: NAS, filserver i Samba AD.

**Utdelning**
En mapp på filservern som nås över SMB, till exempel `\\filer.foretaget.se\ekonomi`. Gruppens medlemmar i katalogen får åtkomst.
_Undvik_: share, nätverksenhet.

**M365-tenant**
Företagets Microsoft 365-miljö (tillval). Skapas och licensieras av en människa; dirigenten konfigurerar domän, användare och Teams via Microsoft Graph med sin egen appregistrering. Användarna kommer från katalogen. Företagets domän kan **federeras** till identitetstjänsten, så att användarna loggar in i M365 med sin passkey.
_Undvik_: Office-kontot, Azure.

**Exportpaket**
Det som `ec-export` tar ut ur företagets befintliga, friska miljö i förväg: användare, grupper och datorer ur AD och Entra ID, DNS-zoner, DHCP-intervall och förslag till dirigentens första frågor. En zip-fil, eventuellt krypterad med en lösenfras (`.ecx`), som förvaras offline och läses in av dirigenten.
_Undvik_: backup, säkerhetskopia (paketet innehåller inga data eller hemligheter).

**Backup**
Krypterade, dagliga kopior av allt i företagets miljö som inte går att bygga om från USB-minnet: dirigentens tillstånd och tjänsternas `/data`. Tas med restic.
_Undvik_: säkerhetskopia (om exportpaketet), snapshot.

**Backupdisk**
En USB-disk med etiketten `EC-BACKUP-<n>` och ett krypterat förråd. Minst två turas om: en sitter i backupvärden, den andra förvaras utanför huset.

**Backuplager**
Tjänsten på backupvärden som tar emot backuperna till disken som sitter i, `backup.<domän>`. Den tar bara emot nya backuper och kan inte ombes radera något; bara den själv rensar gamla.
_Undvik_: backupserver, NAS.

**Molnkopia**
En kopia av backuperna i en S3-hink med Object Lock, som ingen kan radera förrän låstiden gått ut. Tillval.

**Återställningsnyckel**
Det lösenord på 24 ord som krypterar backuperna. Visas en gång vid uppbyggnaden och skrivs ut. Utan den går ingen backup att läsa.

**Återställning**
Att läsa tillbaka backup: en mapp på filservern, en tjänsts data, eller hela företaget när dirigenten installeras från USB-minnet.

**Underhållsfönster**
Söndagar 05.00, då dirigenten startar om det som behöver startas om efter uppdateringar: en maskin eller tjänst i taget, routervärden sist bland värdarna och dirigenten allra sist (ADR 0021). Säkerhetsuppdateringarna installeras varje natt 04.00.
_Undvik_: servicefönster, patchfönster.

**Företagsbeskrivning**
Filen `foretaget.yaml` som beskriver hela den önskade miljön: företaget, nätet, värdarna, tjänsterna, användare och grupper, utdelningar, VPN-enheter, M365 och backup. Inga hemligheter, bara deras namn i valvet (ADR 0022).
_Undvik_: konfigfil, manifest (manifestet är releasens versionsfil).

**Miljörepot**
Git-repot med företagsbeskrivningen. Ligger på git-servern på `git.<domän>`, och under uppbyggnaden på dirigenten. Det som står på `main` gäller.
_Undvik_: infra-repo, config-repo.

**Git-servern**
Tjänsten Forgejo på `git.<domän>`, med inloggning via identitetstjänsten. Där ändras miljön med pull requests.
_Undvik_: GitHub, Gitea.

**Avstämning**
När dirigenten jämför en ny företagsbeskrivning med den förra och kör om de steg som påverkas.
_Undvik_: deploy, sync, reconcile.

**Avvikelse**
Skillnad mellan företagsbeskrivningen och hur det verkligen ser ut, till exempel en brandväggsregel som lagts till direkt på en värd. Larmas i socd. En administratör väljer Rätta (steget körs om) eller Ta in i repot (läget skrivs in i filen).
_Undvik_: drift (betyder något annat på svenska).
