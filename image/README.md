# USB-imagen

Imagen byggs med [mkosi](https://github.com/systemd/mkosi) och är baserad på Ubuntu 24.04 LTS. Den innehåller dirigent, värdagent, Podman och libvirt.

## Bygga

Kräver Linux, root, mkosi (version 20 eller senare), skopeo, zstd och nätåtkomst till Ubuntus paketarkiv och Docker Hub.

```sh
sudo make image          # bygger out/emergencycompany.raw
```

En image som byggs lokalt söker inte efter nyare versioner, eftersom den saknar releasenyckeln (se nedan).

## Releaser

Arbetsflödet Release bygger imagen varje natt om `main` har ändrats, och annars en gång i veckan så att Ubuntus säkerhetsuppdateringar och nya containeravbilder kommer med. Varje release på [releasesidan](https://github.com/clbi/EmergencyCompany/releases) har imagen i delar (`emergencycompany.raw.zst.00`, `.01` …), programmen (`ec-program-linux-amd64.tar.zst`) och en versionsfil (`manifest.json`) som är signerad med releasenyckeln. Se [ADR 0019](../docs/adr/0019-uppdateringar.md).

### Releasenyckeln

Arbetsflödet behöver hemligheten `EC_RELEASE_KEY` (ed25519-nyckelns frö, base64). Skapa den en gång, utan att nyckeln syns på skärmen:

```sh
openssl genpkey -algorithm ed25519 -outform DER | tail -c 32 | base64 | gh secret set EC_RELEASE_KEY -R clbi/EmergencyCompany
```

Byt inte nyckeln i onödan: USB-minnen med den gamla nyckeln slutar då hämta nya versioner och behöver skrivas om.

## Skriva till USB-minne

```sh
# den senaste releasen
cat emergencycompany.raw.zst.* | zstd -d | sudo dd of=/dev/sdX bs=4M conv=fsync status=progress
# eller ett eget bygge
sudo dd if=out/emergencycompany.raw of=/dev/sdX bs=4M conv=fsync status=progress
```

## Nyare version vid installation

När installationsprogrammet startar söker det i upp till 30 sekunder efter den senaste releasen på internet. Om den är nyare än USB-minnet och versionsfilens signatur stämmer frågar det om den ska installeras i stället. Imagen hämtas då och skrivs direkt till måldisken, och varje del och hela imagen kontrolleras mot versionsfilen. Om hämtningen avbryts eller något inte stämmer installeras USB-minnets version, så installationen fungerar alltid utan internet.

## Så fungerar det

1. Maskinen startar från USB-minnet med skrivskyddad rot. Installationsprogrammet visas på skärmen (och på serieporten).
2. Teknikern väljer roll (dirigent eller värd), disk, värdnamn och nätverk.
3. USB-minnets partitioner kopieras till disken, och roll, nätverk och värdnamn skrivs in. Roten växer till hela disken vid första start.
4. Efter omstart startar `ec-dirigent.service` eller `ec-vardagent.service`. En värd visar sin parningskod på konsolen. Dirigentens GUI visas i helskärm på maskinens egen skärm (`ec-kiosk.service`, WebKitGTK:s MiniBrowser i cage) och nås från andra datorer på port 8080. Ctrl+Alt+F1 visar konsolen med adressen och inloggningskoden, Ctrl+Alt+F7 går tillbaka till GUI:t.

## Härdning

Imagen är härdad enligt [ADR 0016](../docs/adr/0016-hardning.md): filerna under `mkosi.extra/etc/` och skriptet `/usr/lib/emergencycompany/harda`, som körs när imagen byggs. Dirigenten får en egen brandvägg (`ec-brandvagg.service`). Så här provas Linux-delen mot CCCP utan att bygga imagen:

```sh
git clone https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP /tmp/cccp
sudo image/harda-test.sh /tmp/cccp
```

## Containeravbilder offline

Avbilderna i [avbilder.txt](avbilder.txt) (Mattermost, Postgres och Samba) hämtas av `make avbilder` och läggs på USB-minnet i `/usr/lib/emergencycompany/images` som zstd-komprimerade docker-arkiv. Värdagenten läser in en avbild därifrån med `podman load` om den saknas lokalt, så tjänsterna startar utan internet. En avbild som inte finns på USB-minnet hämtas från internet som tidigare. Lägg till nya avbilder i listan när en tjänst får en ny standardavbild.

## Testa i QEMU

```sh
sudo make image-test     # startar imagen och installerar på en tom disk, se image/test.py
```

## Testa hela återställningen

```sh
sudo -E make image-e2e   # efter sudo make image
```

[e2e/e2e.py](e2e/e2e.py) installerar imagen som dirigent och värd i QEMU, kopplar ihop dem med bryggor för företagets nät och internet, kör hela planen via dirigentens API och kontrollerar sedan från en klient: DHCP, DNS, internet, LDAP, chatten med passkey, VPN, valvet, socd, Wi-Fi via RADIUS och att brandväggen stoppar trafik utifrån. Kräver KVM; verktygen som behövs står i skriptet. Körs varje natt i GitHub Actions (arbetsflödet Hela återställningen), som sparar konsolloggar och skärmbilder.

## Kända begränsningar

- Datorn måste starta med UEFI och Secure Boot avstängt (imagen är inte signerad).
- Initrd innehåller bara kärnmoduler för att hitta roten: USB-lagring, NVMe, SATA, SD/eMMC, virtio och filsystemen ext4 och FAT. En dator vars systemdisk sitter på en annan styrenhet (till exempel hårdvaru-RAID) kan starta från USB-minnet men inte från den installerade disken förrän modulen läggs till i `KernelModulesInitrdInclude=` i `mkosi.conf`.
