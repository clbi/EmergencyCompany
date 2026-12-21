# 21. Uppdateringar av den driftsatta miljön

Status: beslutad. Claes: "Sen så behöver vi ju hålla allt uppdaterat när det är igång och kör både server side och på klienterna." Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

När företaget är uppbyggt ska det hållas uppdaterat utan att någon behöver komma tillbaka med ett nytt USB-minne. Det som behöver uppdateras är:

| Vad | Var | Hur det kommer dit i dag |
| --- | --- | --- |
| Ubuntu-paketen | Dirigent och värdar | USB-imagen; ingen apt ([ADR 0016](0016-hardning.md) säger "ny image") |
| Kärnan och initrd (en UKI på ESP) | Dirigent och värdar | USB-imagen (issue #146: nu också releasen) |
| Våra program: `dirigent`, `vardagent`, `ec-svc`, `ec-klient` | Dirigent, värdar, tjänsterna, klienterna | USB-imagen |
| Färdiga containeravbilder (Mattermost, Postgres, Samba) | Värdar | USB-minnet ([avbilder.txt](../../image/avbilder.txt)) eller registryt |
| Operativsystemet | Klienter | Windows Update, macOS och apt/dnf via klienthanteringen ([ADR 0008](0008-windows-klienter.md), [ADR 0015](0015-mac-och-linux-klienter.md)) |
| Klientagenten och socd-agent | Klienter | Installeras en gång och uppdateras aldrig |
| Program som klienthanteringen delar ut | Klienter | Installeras en gång och uppdateras aldrig |

Repot får signerade releaser med USB-minnets innehåll (`internal/release`, arbetsflödet `release.yml`): ett manifest signerat med ed25519 och artefakter med SHA-256, bland annat `ec-program-linux-amd64.tar.zst` med alla våra program. USB-minnet uppdaterar sig självt från samma kanal när det har internet. Den här ADR:en gäller miljön som redan körs.

Nätterna är upptagna: backupen körs klockan 01.00 (går att ändra på sidan Backup) och backuplagret rensar och provar förrådet söndagar 03.00 ([ADR 0014](0014-backup.md)).

## Beslut

### Tider

- **Säkerhetsuppdateringar** installeras varje natt 04.00 (med upp till 30 minuters slumpad fördröjning) på dirigent och värdar. Tjänsterna fortsätter köra.
- **Underhållsfönstret** är söndagar 05.00. Då startar dirigenten om det som behöver startas om, en maskin eller tjänst i taget. Ingenting startas om medan en backup körs.
- Klienterna följer klienthanteringens klockslag (standard 03.00), som tidigare.

### Ubuntu-paketen på dirigent och värdar

- Imagen får `apt` och `unattended-upgrades`, med Ubuntus arkiv i `/etc/apt/sources.list.d/ubuntu.sources`. `unattended-upgrades` installerar bara från `noble-security`, varje natt. Det ger samma säkerhetsfixar (OpenSSL, glibc, Podman, libvirt med mera) som Ubuntu ger alla andra, utan att vänta på en ny release.
- Kärnpaketen (`linux-*`) hålls (`apt-mark hold`) och står på `unattended-upgrades` svarta lista. Kärnan startas från en UKI på ESP som byggs med vår egen initrd, så en kärna från apt skulle inte starta. Kärnan uppdateras i stället med releasen (nedan).
- Startar ett paket om sig självt (till exempel `podman` eller `libvirt`) gör det det direkt, som i vanliga Ubuntu. Kräver ett paket omstart (`/run/reboot-required`) startas maskinen om i underhållsfönstret.
- CCCP:s kontroller WC-LNX-UPD-002 och WC-LNX-UPD-003 går därmed igenom på dirigent och värdar; avvikelsen i ADR 0016 tas bort.

### Våra program och kärnan, från releasen

- Dirigenten letar efter en ny release en kvart efter start och sedan varje natt 04.15 (`programuppdatering.Download`), om bygget har en publik releasenyckel. En release vars signatur inte stämmer används inte, och det loggas. En nyare release hämtas till `/var/lib/emergencycompany/dirigent/program` med versionsfilen och signaturen; sidan Datorer visar att den väntar på underhållsfönstret.
- I underhållsfönstret skickar dirigenten programmen till en värd i taget (`PUT /v1/program`, routervärden sist). Värden kontrollerar signaturen och att versionen är nyare själv, den litar inte på dirigenten. Den packar upp programmen och lägger dem på plats med `/usr/lib/emergencycompany/installera-program`, samma skript som lägger dem i imagen, och startar om värdagenten. Varje fil skrivs bredvid den gamla och byter namn, så tjänster som kör behåller sin gamla fil tills de startas om.
- Dirigenten väntar tills värdagenten svarar med den nya versionen. Sedan har värdens tjänster en nyare `ec-svc` än de startade med, och de startas om en i taget (se containeravbilderna nedan). Sist installerar dirigenten programmen på sig själv och startar om.
- Den förra versionen av `dirigent` och `vardagent` sparas som `.forra`. Startar den nya inte (fem försök på två minuter) återställer `ec-forra@.service` den förra. En värd som inte svarar med den nya versionen stoppar underhållet, så att inga fler värdar och inte dirigenten uppdateras, och dirigenten loggar `uppdatering misslyckades`.
- Klienthanteringen delar ut `ec-klient` från tjänsternas rotkatalog, så klienterna får den nya agenten när programmen är installerade på värden (nedan).
- **Kärnan** (issue #146) kommer med releasen som `ec-karna-linux-amd64.tar.zst`, signerad i samma versionsfil som programmen. `scripts/karnartefakt.sh` packar den ur den byggda imagen: UKI:n från ESP (kärnan, vår initrd och kommandoraden), modulerna från `/usr/lib/modules/<version>` och filen `karnversion`. Dirigenten hämtar den tillsammans med programmen 04.15.
- I underhållsfönstret får varje värd kärnan efter programmen (`PUT /v1/karna`), om den kör en annan kärna och inte redan fått den. Värden kontrollerar signaturen själv och att releasen inte är äldre än dess program, så att en gammal signerad kärna inte kan skickas dit. `/usr/lib/emergencycompany/installera-karna` lägger modulerna på plats och UKI:n på ESP som `<prefix>-<version>+3.efi`, med samma prefix som UKI:n som körs så att systemd-boot väljer den nyaste versionen. Skriptet skriver `/run/reboot-required` som apt gör, så dirigenten startar om värden direkt efteråt (och väntar ut en pågående backup, som vid andra omstarter). Dirigenten får sin kärna sist, före sin egen omstart.
- **Boot counting**: systemd-boot provar den nya kärnan tre gånger (`+3`). Kommandoraden har `panic=10 rd.emergency=reboot`, så en kärna som inte startar startar om maskinen i stället för att stanna i ett nödskal. Efter tre försök går systemd-boot tillbaka till den förra kärnan. `ec-start-klar.service` lyckas när maskinens agent har kört en halv minut utan att starta om; först då nås `boot-complete.target` och `systemd-bless-boot` tar bort räknaren ur namnet.
- Startar värden om med en annan kärna än den nya stoppar dirigenten underhållet och loggar `uppdatering misslyckades` med `arbetslast=kärna`, som när programmen inte startar. En kärna som inte startade (`+0` i namnet) installeras inte igen; dirigenten larmar om den en gång per dygn tills en nyare release kommer.
- Kärnan från USB-minnet tas aldrig bort, och av kärnorna från releaser behålls bara den som körs och den nya (ESP är 512 MB).
- Kärnan byts bara i underhållsfönstret och bara när det finns en nyare release, som programmen. En kärna som hänger utan att panika (ingen omstart) startas inte om av sig själv; då måste någon starta om maskinen, och systemd-boot har redan räknat ner försöket.

### Containeravbilderna

- Avbilderna har en tagg som följer en version med patchar (`postgres:16-alpine`, `mattermost-team-edition:10.11`). Värdagenten hämtar samma tagg på nytt en gång per dygn om värden har internet (`podman pull`). Har avbilden ändrats startas tjänsten om i underhållsfönstret.
- Nya huvudversioner (till exempel Mattermost 11) kommer bara med en ny release, eftersom de kan kräva migrering och provas i repot först.

### Klienterna

- **Klientagenten uppdaterar sig själv.** Instruktionerna får fältet `agent` med version, adress och SHA-256 för datorns plattform. Har agenten en annan version hämtar den den nya, kontrollerar SHA-256, byter ut sig själv och startar om. På Windows byts den körande filen med namnbyte (`ec-klient.exe` → `ec-klient.exe.forra`), som Windows tillåter.
- **socd-agent** installeras om när dess SHA-256 i instruktionerna ändras. Agenten sparar vilken den installerade.
- **Utdelade program** som ska hållas uppdaterade (`Package.Upgrade`, till exempel chattprogrammet) installeras om när filens SHA-256 ändras, det vill säga när klienthanteringen får en ny version från releasen eller administratören laddar upp en.
- **Microsofts andra program** (Office, .NET med flera) uppdateras med Windows Update (`AllowMUUpdateService`). Appar från Microsoft Store uppdateras automatiskt.
- **Linux-klienterna** installerar alla uppdateringar från distributionens arkiv och från tredjepartsarkiv som datorn har lagt till (`Unattended-Upgrade::Origins-Pattern` med alla ursprung), och Flatpak-appar uppdateras varje natt om Flatpak finns. På Mac uppdateras App Store-appar automatiskt sedan tidigare.
- Agenten rapporterar om datorn väntar på omstart. Klienter startas inte om av klienthanteringen; Windows Update och macOS sköter det själva utanför arbetstid.

### Vad som syns

- Sidan Datorer visar för dirigenten och varje värd när säkerhetsuppdateringar senast installerades, om omstart väntar, vilken kärna som körs (och om en ny kärna inte startade) och vilken version av våra program som körs, och för varje klient agentens version och om datorn väntar på omstart. En version som är äldre än den senaste visas som *gammal*.
- Dirigenten loggar `uppdatering misslyckades`, `omstart misslyckades` och `ingen säkerhetsuppdatering` (när en maskin inte uppdaterats på tre dygn), och socd larmar på dem (`internal/services/socd/rules/uppdateringar.yml`).

## Konsekvenser

- Dirigent och värdar ändras efter installationen. Det de kör är inte längre exakt det som finns på USB-minnet, men det är fortfarande signerade releaser och Ubuntus signerade paket. Vill man ha ett känt läge installerar man om från ett nytt USB-minne, som förut.
- Utan internet uppdateras ingenting, och sidan Datorer visar det. Imagen fungerar som tidigare.
- Söndagar 05.00 kan tjänsterna vara borta några minuter. Routervärden startas om sist bland värdarna, och dirigenten allra sist.
- En release som inte startar på en värd stoppas av återställningen till `.forra`, och resten av värdarna uppdateras inte förrän felet är rättat; dirigenten loggar det.
- Det går inte att prova kärnbytet helt i CI. Go-delen och `installera-karna` provas med enhetstester; själva starten med boot counting måste provas i QEMU.
