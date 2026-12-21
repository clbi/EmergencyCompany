# 1. Förberedelser

## Det här behöver du

| Vad | Krav | Kommentar |
|---|---|---|
| USB-minne | Minst 8 GB | Samma minne används till alla maskiner. Se [hårdvarukraven](#hårdvarukrav). |
| Dirigent | En dator med UEFI, ett nätverkskort, skärm och tangentbord | Kör bara GUI:t och planen. En bärbar dator räcker. |
| Värd | En dator med UEFI och **två nätverkskort** | Blir router, brandvägg och kör alla tjänster. Ett USB-nätverkskort räcker som andra kort. |
| Switch | En egen, ren switch för det nya nätet | Det gamla, smittade nätet ska inte användas. |
| Internet | En kabel från internetleverantören (eller en 4G-router) till värdens WAN-kort | WAN får adress via DHCP. Statisk WAN-adress stöds inte än. |
| Exportpaket | `.zip` eller `.ecx` från `ec-export`, och lösenfrasen | Frivilligt men sparar mycket tid. |
| Windows 11-ISO | Laddas ned av värden om den har internet, annars länk från microsoft.com eller ett andra USB-minne | Bara om Windows-datorer ska installeras. |

### Hårdvarukrav

Alla maskiner ska vara x86-64 (amd64). ARM, till exempel Mac med Apple-processor eller Raspberry Pi, stöds inte som dirigent eller värd.

| | Minimum | Rekommenderat |
|---|---|---|
| **USB-minne** | 8 GB | 16 GB, USB 3 |
| **Dirigent**, processor | 2 kärnor | 4 kärnor |
| **Dirigent**, minne | 4 GB | 8 GB |
| **Dirigent**, disk | 16 GB | 128 GB SSD |
| **Dirigent**, övrigt | Ett nätverkskort, skärm och tangentbord | Trådbundet nätverkskort, skärm minst 1366×768 |
| **Värd**, processor | 4 kärnor | 8 kärnor med virtualisering (VT-x/AMD-V) |
| **Värd**, minne | 8 GB | 32 GB |
| **Värd**, disk | 64 GB | 512 GB–1 TB SSD |
| **Värd**, nätverk | Två nätverkskort (ett kan vara USB) | Två inbyggda 1 Gbit/s-kort |

Lägg till för varje Windows-dator som ska köras som VM på värden: **4 GB minne, 2 kärnor och 64 GB disk**. Lägg också till filserverns data på värdens disk, med marginal för att den växer.

Siffrorna gäller ett företag med upp till ungefär 50 användare. Hela återställningen testas varje natt i QEMU med dirigenten på 2 kärnor, 3 GB minne och 8 GB disk och värden på 3 kärnor, 7 GB minne och 24 GB disk, utan Windows och M365 (se [image/e2e](../../image/e2e)). Minimum ovan har lite marginal till det. Rekommenderat ger plats för filer, loggar i socd, chatthistorik och uppdateringar under flera år.

**USB-minnet.** Imagen är 4,9 GB okomprimerad, så ett minne på 8 GB räcker. USB 3 gör installationen märkbart snabbare. Ett andra USB-minne på minst 8 GB behövs för Windows 11-ISO:n om maskinerna inte har internet.

**Dirigenten** kör bara GUI:t och planen och styr den nattliga backupen. En vanlig bärbar dator räcker. Om hela företaget ska återställas från molnkopian hämtas en natts backup till dirigentens disk först, så disken måste då rymma hela backupen (ungefär lika mycket som värdarnas data).

**Värden** (den första blir router) kör alla tjänster: DNS, DHCP, katalog, inloggning, PKI, valv, RADIUS, VPN, socd, chatt med Postgres, CCCP, filserver och Samba AD. Fler värdar som paras senare behöver samma minimum men bara ett nätverkskort.

**Backupdiskar** (USB-diskar som byts varje vecka, förbereds på sidan Backup, se [ADR 0014](../adr/0014-backup.md)) bör vara minst dubbelt så stora som värdarnas data. Två eller fler, så att en alltid förvaras utanför huset.

### Krav på maskinerna

- **UEFI och Secure Boot avstängt.** Imagen är inte signerad. Ändra i datorns firmwareinställningar innan du bootar.
- **Disken raderas.** Installationsprogrammet skriver över hela den disk du väljer.
- **Diskstyrenhet.** Imagen hittar NVMe, SATA, SD/eMMC, USB och virtio. En server med hårdvaru-RAID kan starta från USB-minnet men inte från disken efter installationen (se [image/README.md](../../image/README.md)). Välj en annan maskin eller sätt RAID-kortet i HBA/AHCI-läge.
- **Windows-VM:ar på värden** kräver att processorn har virtualisering påslagen (VT-x/AMD-V i firmware). Varje VM får 4 GB minne, 2 processorer och 64 GB disk. Räkna med det utöver tjänsterna när du väljer värd. Utan virtualisering hoppar planen över VM:arna; fysiska datorer kan ändå installeras via nätverket.

## Skriva imagen till USB-minnet

Hämta alla filer `emergencycompany.raw.zst.00`, `.01` … från den senaste releasen på [releasesidan](https://github.com/clbi/EmergencyCompany/releases/latest). En ny release byggs varje natt när koden ändrats och annars varje vecka.

```sh
cat emergencycompany.raw.zst.* | zstd -d | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
```

Ett äldre USB-minne fungerar också: om maskinen har internet när den startar hämtar installationsprogrammet den senaste versionen (se [installationen](02-installation.md#installationsprogrammet)).

Kontrollera med `lsblk` att `/dev/sdX` verkligen är USB-minnet.

## Exportpaketet (görs i förväg, när miljön är frisk)

`ec-export` tar ut användare, grupper, datorer, DNS-zoner och DHCP-intervall ur företagets AD och Entra ID. Det ändrar ingenting och tar inte med lösenord, hashar, nycklar eller data. Det bästa är att kunden kör det en gång i månaden som en schemalagd aktivitet och förvarar paketet och lösenfrasen offline, åtskilda.

På en domänansluten Windows-dator, inloggad som vanlig domänanvändare:

```powershell
.\ec-export-windows-amd64.exe -ad -dhcp-server dhcp01 -entra -krypterat
```

Alla flaggor och vad som tas med står i [docs/export.md](../export.md).

Om du kommer efter attacken och inget paket finns: kör inte `ec-export` mot en domänkontrollant som kan vara komprometterad om du inte vet vad du gör. Lägg hellre in användarna från en lönelista eller en CSV-fil (se [kapitel 4](04-anvandare.md)).

Skriv ut paketets `rapport.txt`. Sist i den finns en checklista med det som inte går att ta ut automatiskt: inloggning hos domänregistratorn, internetleverantörens uppgifter, Wi-Fi, verksamhetssystem, skrivare, var säkerhetskopiorna finns och en kontaktlista.

## Samla in på plats

Innan du börjar, ta reda på:

- **Företagets domän**, till exempel `foretaget.se`, och vem som kan ändra dess publika DNS (behövs för M365).
- **Ett nytt IP-nät** som inte krockar med det gamla. Förslag: `10.20.0.0/24`, eller `10.30.0.0/24` om det gamla nätet var `10.20.0.0/24`.
- **Om M365 ska användas**, och i så fall en global administratör i tenanten (eller att ni skapar en ny tenant).
- **Hur Windows-datorerna ska anslutas** (Samba AD eller Entra ID, se [kapitel 5](05-windows-och-m365.md)).
- **Den publika IP-adressen** eller ett namn för VPN:et, om personalen ska jobba hemifrån.
