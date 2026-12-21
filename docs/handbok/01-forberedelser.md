# 1. Förberedelser

## Det här behöver du

| Vad | Krav | Kommentar |
|---|---|---|
| USB-minne | Minst 8 GB | Imagen är drygt 4 GB okomprimerad. Samma minne används till alla maskiner. |
| Dirigent | En dator med UEFI, ett nätverkskort, skärm och tangentbord | Kör bara GUI:t och planen. En bärbar dator räcker. |
| Värd | En dator med UEFI och **två nätverkskort** | Blir router, brandvägg och kör alla tjänster. Ett USB-nätverkskort räcker som andra kort. |
| Switch | En egen, ren switch för det nya nätet | Det gamla, smittade nätet ska inte användas. |
| Internet | En kabel från internetleverantören (eller en 4G-router) till värdens WAN-kort | WAN får adress via DHCP. Statisk WAN-adress stöds inte än. |
| Exportpaket | `.zip` eller `.ecx` från `ec-export`, och lösenfrasen | Frivilligt men sparar mycket tid. |
| Windows 11-ISO | Länk från microsoft.com eller ett andra USB-minne | Bara om Windows-datorer ska installeras. |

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
