# USB-imagen

Imagen byggs med [mkosi](https://github.com/systemd/mkosi) och är baserad på Ubuntu 24.04 LTS. Den innehåller dirigent, värdagent, Podman och libvirt.

## Bygga

Kräver Linux, root, mkosi (version 20 eller senare) och nätåtkomst till Ubuntus paketarkiv.

```sh
sudo make image          # bygger out/emergencycompany.raw
```

Imagen byggs också av GitHub Actions (arbetsflödet USB-image, manuellt eller vid en `v*`-tagg) och laddas upp som `emergencycompany.raw.zst`.

## Skriva till USB-minne

```sh
# från GitHub Actions: zstd -d emergencycompany.raw.zst
sudo dd if=out/emergencycompany.raw of=/dev/sdX bs=4M conv=fsync status=progress
```

## Så fungerar det

1. Maskinen startar från USB-minnet med skrivskyddad rot. Installationsprogrammet visas på skärmen (och på serieporten).
2. Teknikern väljer roll (dirigent eller värd), disk, värdnamn och nätverk.
3. USB-minnets partitioner kopieras till disken, och roll, nätverk och värdnamn skrivs in. Roten växer till hela disken vid första start.
4. Efter omstart startar `ec-dirigent.service` eller `ec-vardagent.service`. En värd visar sin parningskod på konsolen; dirigentens GUI nås på port 8080.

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
- Initrd innehåller alla kärnmoduler och är därför stor (cirka 400 MB), vilket gör starten från USB långsam. Kan bantas när vi vet vilken hårdvara som ska stödjas.
- Containerimages hämtas från internet. Offline-läge med images på USB-minnet kommer senare.
