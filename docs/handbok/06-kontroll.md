# 6. Kontrollera resultatet

Gå igenom listan från en vanlig dator som är kopplad till den nya switchen, inte från dirigenten. Datorn ska lita på företagets CA (`http://<dirigent>:8080/foretags-ca.crt` eller `https://pki.<domän>/ca.crt`).

## Planen

- [ ] Alla steg på sidan **Plan** är klara eller medvetet överhoppade. Inga steg står på misslyckat.
- [ ] Sammanfattningen i **Inloggning och tjänster är klara** är fotograferad eller utskriven.

## Nätet

- [ ] Datorn får en adress i .100–.249 via DHCP, med gateway och DNS på routern (.1).
- [ ] `nslookup id.<domän>` svarar med .10 och `nslookup www.google.com` svarar.
- [ ] Webbsidor på internet går att öppna.
- [ ] Från internet (till exempel en telefon på 4G) svarar inte dirigentens GUI eller någon tjänst. Bara VPN:et är öppet.

## Inloggning och tjänster

- [ ] Du kan logga in på `https://id.<domän>` med ett startlösenord och skapa en passkey.
- [ ] `https://chatt.<domän>`: inloggning med passkey fungerar. Du är administratör där (först inloggad).
- [ ] En dator med klientagenten har fått programmet Mattermost inom några minuter. Det öppnar `https://chatt.<domän>` direkt, utan att någon skriver in adressen.
- [ ] `https://valv.<domän>`: posterna för RADIUS och socd finns, och en medlem i `admins` ser *Tjänsternas lösenord*.
- [ ] Sidan **Datorer** i dirigenten: alla värdar svarar och inga tjänster är röda.
- [ ] Wi-Fi: en telefon ansluter med användarnamn och lösenord (EAP-TTLS, PAP).
- [ ] `https://vpn.<domän>`: en telefon lägger till en enhet, skannar QR-koden och når `https://chatt.<domän>` över 4G.
- [ ] `\\filer.<domän>\gemensam` och `\\filer.<domän>\hem` öppnas med användarnamn och lösenord från katalogen.
- [ ] `https://soc.<domän>`: inloggning med lösenordet från valvet fungerar, och det finns loggar från dirigenten, värden och tjänsterna. Lägg till en passkey där.

## Windows (om valt)

- [ ] En installerad dator har namnet `PC-000n` och går att logga in på med ett konto från katalogen (Samba AD) eller jobbkontot (Entra ID).
- [ ] Datorn syns med loggar i socd.
- [ ] Datorn har en tid i kolumnen *Härdad* på sidan Datorer och inget härdningsfel. Härdningen körs en gång per dygn och efter varje ny version ([ADR 0016](../adr/0016-hardning.md)). Mac- och Linux-datorer kontrolleras på samma sätt.
- [ ] Windows-datorn visar *krypterad* (eller *krypteras*) under BitLocker. Lösenordet till det lokala administratörskontot `ec-admin` och BitLocker-nyckeln visas med *Visa* på samma rad; den inbyggda administratören är avstängd.
- [ ] På sidan Datorer står *på kontoret* i kolumnen *VPN* för en dator på kontorets nät. Tas den med hem (eller kopplas till en mobil hotspot) står det *uppe* med en adress inom någon minut, och `https://chatt.<domän>` går att öppna.

## Microsoft 365 (om valt)

- [ ] Sidan **Microsoft 365** visar domänen som verifierad och användarna som synkade.
- [ ] En användare loggar in på office.com (med passkey om federationen valdes).
- [ ] E-post från internet kommer fram (MX hos DNS-leverantören).

## Lämna över

- [ ] Kundens IT-ansvarige finns i `admins`, har en passkey och kan logga in i dirigenten, valvet och socd.
- [ ] Startlösenorden är överlämnade personligen.
- [ ] Gruppen `admins` innehåller bara de som ska vara där.
- [ ] Kunden vet att **backup inte finns än** (fas 5) och att dirigenten kan stängas av utan att tjänsterna påverkas. Spara den ändå: den behövs för att lägga till användare, och dess tillstånd behövs om något ska byggas om.
- [ ] Exportpaketet och USB-minnet tas med eller lämnas inlåsta.
