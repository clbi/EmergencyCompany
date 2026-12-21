# 8. Windows-klienter: installation, anslutning och klienthantering

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

## Sammanhang

Fas 4 ska installera Windows-maskiner automatiskt, både som VM:ar på en värd och som fysiska datorer via nätverksboot, ansluta dem till Entra ID eller Samba AD enligt [ADR 0003](0003-windows-anslutning.md), och hålla dem uppdaterade med egen klienthantering. Windows kan inte ligga på USB-minnet av licensskäl, och Windows Setup läser bara installationsmediets UDF-filsystem.

## Beslut

### Installationsmedia

- Planen frågar först om värden ska ladda ned Windows 11 från Microsoft själv (tillägg december 2026):
  - vanlig Windows 11 på engelska (English International, en-GB), som Claes valt: värden hämtar en länk från Microsofts nedladdningssida med samma anrop som sidan och skriptet Fido (vlscppe, ov-df, software-download-connector). Flödet är inte dokumenterat och kan sluta fungera när Microsoft ändrar det; det provas bara mot en låtsasserver.
  - Windows 11 Enterprise Evaluation (engelska, en-GB): länken läses från Evaluation Center, med en känd fwlink som reserv. Svarsfilen väljer avbild 1 och utelämnar produktnyckeln. Den slutar fungera efter 90 dagar och är en nödlösning.
  - Misslyckas nedladdningen, eller väljer teknikern att ange ISO:n själv, frågar planen efter en Windows 11-ISO: en https-länk (till exempel den tidsbegränsade länken från Microsofts nedladdningssida) eller en sökväg på värden (till exempel ett andra USB-minne).
- Värdagenten hämtar ISO:n och packar upp den med `7z` (som läser UDF) till `/var/lib/emergencycompany/media/<namn>`. Den uppackade katalogen används av både VM:ar och nätverksboot.
- Produktnyckel är ett frivilligt svar. Utan nyckel används Microsofts generiska installationsnyckel för Pro, och maskinen aktiveras senare.

### Samma svarsfil överallt

Dirigenten skriver en `autounattend.xml` per installation. Den hoppar över alla frågor i Setup och OOBE, sätter datornamn (`PC-<löpnummer>`), språk och tidszon, ger den inbyggda administratören ett slumpat lösenord (sparas i valvet) och kör i `specialize`-steget `setup.ps1` från klienthanteringen (över HTTP, kontrollerad mot SHA-256 i svarsfilen). Skriptet innehåller företagets CA och klientagentens SHA-256, installerar CA:n och hämtar agenten över HTTPS.

### VM:ar

libvirt med UEFI, Secure Boot och emulerad TPM (`swtpm`) så att Windows 11 accepterar maskinen. Disken är SATA och nätverkskortet e1000e, så att inga extra drivrutiner behövs. Installations-ISO:n och en liten ISO med svarsfilen (skapad med `xorriso` på värden) kopplas in som cd-enheter.

### Fysiska datorer via nätverksboot

En egen tjänst, `windeploy`, på routervärden med en egen adress (`deploy`, .16) enligt mönstret i [ADR 0007](0007-fas3-tjanster-pa-routern.md):

- DHCP pekar PXE-klienter dit. UEFI får `snponly.efi`, BIOS `undionly.kpxe` (från Ubuntus ipxe-paket) via TFTP, och iPXE hämtar sedan ett skript över HTTP.
- iPXE startar Windows PE ur installationsmediets `boot.wim` med `wimboot` och lägger in en `winpeshl.ini` och ett startskript. Skriptet ansluter till en skrivskyddad SMB-utdelning med installationsfilerna och kör `setup.exe` med svarsfilen.
- SMB-utdelningen körs av `smbd` i samma container som tjänsten, med ett eget konto vars lösenord står i startskriptet. Utdelningen innehåller bara Microsofts installationsfiler.
- iPXE är inte signerat av Microsoft, så Secure Boot måste vara avstängt på fysiska datorer under installationen. GUI:t säger det.

### Samba AD

- Körs som en container på routervärden med en egen adress (`ad`, .17). Avbilden `ghcr.io/clbi/emergencycompany/samba` (Ubuntu 24.04 med Samba) byggs i CI. Tjänstekoden är `ec-svc sambaad`, som monteras in från värdens rotkatalog för tjänster, så att avbilden bara behöver bytas när Samba uppdateras.
- Domänen är `ad.<företagets domän>`, eftersom Microsoft avråder från att AD äger samma namn som webben. Företagets DNS vidarebefordrar den zonen till Sambas egen DNS.
- Katalogen är sanningskällan. `sambaad` synkar användare och grupper därifrån en gång i minuten. Lösenord synkas som NT-hash: katalogen sparar en NT-hash bredvid argon2id-hashen när lösenordet sätts, och lämnar bara ut den till Samba-tjänsten över ömsesidig TLS. Användare kan därför inte byta lösenord i Windows; det görs i katalogen.
- Ett eget anslutningskonto (`ec-join`) får ansluta datorer. Lösenordet ligger i valvet och i svarsfilen.
- Samba AD är också filserver med en gemensam utdelning och hemkataloger.

### Entra ID

Entra-anslutning kräver ett konto i tenanten och kan inte förberedas offline. Svarsfilen hoppar då inte över OOBE:s kontosida, så användaren loggar in med sitt jobbkonto och maskinen ansluts till Entra ID. Klientagenten installeras ändå i `specialize`. Autopilot och provisioneringspaket utreds tillsammans med M365-delen.

### Klienthantering

- En egen tjänst, `klient` (`https://klient.<domän>`, adress .18), och en egen Windows-tjänst, `ec-klient`, skriven i Go.
- Agenten registrerar sig med en installationstoken från svarsfilen och får ett klientcertifikat från klienttjänstens egen CA. Därefter checkar den in var femte minut över ömsesidig TLS.
- Svaret innehåller policyer (registervärden under `HKLM`), Windows Update-inställningar (som policyregistervärden) och programpaket (MSI eller EXE med SHA-256, installationsargument och en registernyckel som visar att paketet finns). Agenten rapporterar maskininfo, installerade paket och resultat.
- Dirigenten konfigurerar policyer och paket och visar klienterna i GUI:t.

### Loggning

Windows-klienterna loggar till socd med socd-agenten, som klienthanteringen installerar som ett paket när socd finns ([#47](https://github.com/clbi/EmergencyCompany/issues/47)).

## Konsekvenser

- Routervärden behöver adresserna .16–.18 lediga (socd fick .15, se ADR 0009), vilket gäller eftersom DHCP delar ut .100–.249.
- USB-imagen får paketen `ovmf`, `swtpm`, `xorriso`, `7zip` och `ipxe`, samt `wimboot` från iPXE-projektet.
- NT-hashen är lika svag som i Active Directory. Den lämnas aldrig ut av katalogens vanliga API.
- Kerberos-nycklar för AES skapas inte från en NT-hash, så Samba delar ut RC4-biljetter tills användaren byter lösenord i katalogen efter att Samba AD startat. Då skickar katalogen även lösenordet i klartext till Samba-tjänsten en gång, så att AES-nycklar skapas.
- Hela Windows-flödet kan inte köras i CI. Tjänsterna testas med enhetstester och Samba AD i container; själva Windows-installationen testas på riktig hårdvara eller en värd med KVM.
