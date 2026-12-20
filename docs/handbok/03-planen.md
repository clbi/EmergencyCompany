# 3. Planen i GUI:t

Sidan **Plan** visar alla steg med tillstånd (väntar, kör, klart, misslyckat, väntar på svar) och en ruta för varje öppen fråga. Steg utan beroenden till varandra körs samtidigt, så frågorna kommer inte alltid i samma ordning. Allt du svarar sparas på dirigenten; om dirigenten startas om fortsätter planen där den var. Under stegen finns **Besvarade frågor**. Där kan ett svar ändras med **Ändra svar** så länge inget annat steg har kört klart med det; steget som ställde frågan ställer den då igen med det gamla svaret som förslag, och stegen som använt svaret körs om. Domännamn, nät och nätverkskort används av nästan alla steg från **Brandvägg och router** och framåt, så de går att rätta tills routern har kört klart, och LAN/WAN så länge routersteget väntar på svar eller har misslyckats. Därefter visar listan varför svaret inte kan ändras, och då återstår ominstallation. Läs därför igenom svaret innan du skickar.

Hela flödet med alla steg, frågor och beroenden finns i [flödesschemat](installationsflode.svg).

Ett steg som misslyckas får knappen **Försök igen**. Se [Felsökning](08-felsokning.md).

## Börja med exportpaketet

Har du ett exportpaket: öppna sidan **Exportpaket** innan du svarar på något. Välj filen och skriv lösenfrasen om den är krypterad (`.ecx`). Företagets namn och domän fylls då i som förslag på frågorna.

Nätet föreslås inte från paketet utan från installationens adresser. Ligger dirigent eller värd i det gamla nätet visar sidan en varning och föreslår ett annat nät; installera då om dem i det nätet om det gamla nätet fortfarande sitter på samma kabel.

Sidan visar också interna DNS-namn som pekade på det gamla nätet, DHCP-reservationer (ofta skrivare), datorer per operativsystem och checklistan över det som samlas in för hand.

## Frågorna, steg för steg

### Företagets uppgifter

- **Vad heter företaget?** Visas i gränssnitt och M365.
- **Vilket domännamn ska den nya miljön använda?** Till exempel `foretaget.se`. Alla interna namn blir `<tjänst>.foretaget.se` (`id`, `chatt`, `valv`, `vpn`, `pki`, `soc`, `deploy`, `ad`, `klient`, `filer`), och e-post och M365 använder samma domän. Ta företagets riktiga domän, inte en påhittad.

### Para ihop värd

Dirigenten letar efter värdar på nätet. Steget står på "letar efter värdar…" tills värden har startat.

- **Flera värdar hittades. Vilken ska paras ihop först?** Bara om flera värdar svarar. Välj den med två nätverkskort; den blir router och kör planens tjänster. Fler värdar (till exempel en kraftigare maskin för VM:ar eller backupvärden) parar du på sidan **Datorer** under *Lägg till värd*, med koden från deras skärm. Är socd igång börjar de skicka sina loggar dit direkt; annars kopplas de in när steget Loggning och larm körs.
- **Ange koden som visas på skärmen på värden.** Sex siffror från värdens konsol. Koden bevisar att det är rätt maskin.

### Nätverksplan

- **Vilket IP-nät ska den nya miljön använda?** Frågan kommer när värden är parad. Förslaget är nätet som dirigent och värd installerades i, till exempel `10.20.0.0/24`; ta det. Ett nät som inte innehåller båda maskinerna nekas med ett fel som säger vilken adress som inte passar. Mellan /16 och /27, privat. Routern får första adressen, tjänsterna .10–.21 och DHCP .100–.249.

### Brandvägg och router

- **Vilket nätverkskort går till företagets nya nät (LAN)?** Förslaget är kortet dirigenten når värden på. Datorerna ansluts hit och får adress via DHCP.
- **Vilket nätverkskort går mot internet (WAN)?** Förslaget är kortet som har väg mot internet. Allt som kommer in här stoppas av brandväggen, utom VPN (UDP 51820). Kortet som dirigenten når värden på nekas, eftersom det sitter på företagets nät.

Har värden bara ett kort misslyckas steget med "routern behöver två". Sätt i ett USB-nätverkskort, starta om värden och tryck **Försök igen**.

Därefter startar **DNS**, **Tidsserver (NTP)**, **Användarkatalog (LDAP)** och **DHCP** utan frågor. Steget **Nätet är klart** säger vilka adresser datorerna får.

### Företagets certifikat, inloggning och valv

**Företagets certifikat (PKI)**, **Inloggningstjänst med passkeys** och **Hemlighetsvalv** startar utan frågor. Företagets CA kan laddas ner på `https://pki.<domän>/ca.crt` eller från dirigenten på `/foretags-ca.crt`. Datorer och telefoner måste lita på den för att slippa certifikatvarningar.

När inloggningstjänsten är igång: lägg till dig själv i gruppen `admins` under **Användare**. Då kan du logga in i dirigenten med ditt konto och din passkey (se [kapitel 4](04-anvandare.md)).

### Wi-Fi, chatt och socd

Startar utan frågor:

- **Wi-Fi-inloggning (RADIUS)**: ställ in accesspunkterna på WPA2/WPA3-Enterprise med RADIUS-server routerns adress, port 1812. Hemligheten finns i valvet under *RADIUS för Wi-Fi-accesspunkterna*. Användarna väljer EAP-TTLS med PAP, servernamnet `radius.<domän>` och företagets CA.
- **Chatt (Mattermost)** på `https://chatt.<domän>`. Den som loggar in först blir administratör där, så logga in själv direkt.
- **Loggning och larm (socd)** på `https://soc.<domän>`. Lösenordet ligger i valvet under *socd (loggar och larm)*. Se [kapitel 7](07-larm.md).
- **Efterlevnad och sårbarheter (CCCP)** på `https://cccp.<domän>`. Logga in med din passkey (gruppen `admins`); reservkontot `admin` ligger i valvet under *CCCP-servern (reservkonto)*. Dirigenten och värdarna granskar sig själva varje dygn och skickar rapport och programlista dit, och klienterna gör det via klienthanteringen. Där ser du varje maskins poäng, vilka kontroller som inte uppfylls, kända sårbarheter och vad som ska patchas först.

### VPN (WireGuard)

- **Vilken adress når VPN:et från internet?** Företagets publika IP-adress eller ett namn som pekar på den. Förslaget är WAN-kortets adress. Sitter värden bakom internetleverantörens router (WAN-adressen är privat, till exempel 192.168.x.x) måste UDP 51820 vidarebefordras dit, och du svarar med den publika adressen.

Företagets datorer (Windows, Mac och Linux med klientagenten) får sedan en egen tunnel automatiskt. Den är uppe från att datorn startar så fort datorn är utanför kontoret, och tas ner på kontorets nät, med kabel eller Wi-Fi ([ADR 0018](../adr/0018-vpn-alltid-uppe.md)). Användarna gör ingenting. Telefoner och egna enheter läggs till på `https://vpn.<domän>`, där användaren skannar QR-koden i WireGuard-appen.

### Microsoft 365, Windows och filserver

Frågan om **Microsoft 365** kommer tidigt, direkt efter företagets uppgifter. Resten av M365-frågorna kommer när routern ger dirigenten internet. **Windows**-frågorna kommer när katalogen är igång. De beskrivs i [kapitel 5](05-windows-och-m365.md).

**Filserver** startar utan frågor på `\\filer.<domän>`, med en utdelning per grupp i katalogen, `\\filer.<domän>\gemensam` och var och ens `\\filer.<domän>\hem`.

### Inloggning och tjänster är klara

Sista steget sammanfattar alla adresser. Ta en bild av det eller skriv ut sidan.
