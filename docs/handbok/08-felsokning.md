# 8. Felsökning

## Allmänt

- Ett misslyckat steg visar felet i GUI:t. Rätta orsaken och tryck **Försök igen**. Steg som beror på det startar när det blir klart.
- Dirigenten sparar svar och tillstånd. En omstart av dirigenten eller värden gör inget; planen fortsätter.
- Ett felaktigt svar ändras under **Besvarade frågor** på sidan Plan, så länge inget annat steg har kört klart med det (se [kapitel 3](03-planen.md)). Har svaret redan använts säger listan av vilka steg, och då måste dirigent och värd installeras om.
- När socd är igång finns alla loggar där, sökbara, även från uppbyggnaden (de buffras tills socd svarar).
- Dirigent och värdar är härdade ([ADR 0016](../adr/0016-hardning.md)). Dirigentens GUI nås bara på port 8080 och allt annat in till dirigenten är stängt. Värdarna släpper bara in värdagenten (7443) och portarna som tjänsterna på dem behöver. Svarar en tjänst inte från nätet men är igång: se efter rader med `ec-brandvagg nekad` i värdens logg i socd, där syns porten som stoppas. Ett lokalt konto spärras i 15 minuter efter fem felaktiga lösenord, och ett inaktivt skal loggas ut efter 15 minuter.
- När en tjänst inte startar visar stegets fel de sista raderna i tjänstens logg. Hela loggen för varje tjänst finns på sidan **Datorer** (*Visa logg*), även innan socd är igång. Du behöver aldrig ett skal på värden.

## Installationen

| Symptom | Orsak och åtgärd |
|---|---|
| Maskinen startar inte från USB-minnet | UEFI krävs och Secure Boot måste vara avstängt. |
| "hittade ingen disk att installera på" | Ingen intern disk syns. Kontrollera diskstyrenheten (RAID-läge → AHCI/HBA). |
| Startar från USB-minnet men inte från disken efter installationen | Diskstyrenheten saknas i initrd (till exempel hårdvaru-RAID). Använd en annan maskin. |
| "en installation pågår redan på en annan skärm" | Installationsprogrammet körs både på skärmen och serieporten. Använd den som redan är igång. |

## Para ihop värd

| Symptom | Orsak och åtgärd |
|---|---|
| Steget står länge på "letar efter värdar…" | Värden har inte startat än, sitter inte på samma switch som dirigenten, eller dirigenten och värden är i olika nät. Kontrollera kablar och adresserna från installationen. |
| "fel kod" | Läs koden från värdens skärm igen. Efter fem fel visar värden en ny kod. |
| En extra värd syns inte under *Lägg till värd* | Samma orsaker som ovan. Värden annonserar sig var femte sekund; sidan uppdateras var tionde. |
| Värden står som "svarar inte" på sidan Datorer | Den är avstängd eller har tappat nätet. Tjänsterna på routervärden påverkas inte av en extra värd. |

## Nätet

| Symptom | Orsak och åtgärd |
|---|---|
| "routern behöver två" | Värden har bara ett kort. Sätt i ett USB-nätverkskort, starta om värden, **Försök igen**. |
| LAN och WAN förväxlade | Datorerna får ingen adress och internet når inte ut. Svaren går att ändra under **Besvarade frågor** så länge routersteget väntar eller har misslyckats. När routern väl kört klart startar DNS, NTP och LDAP direkt med samma svar, och då måste dirigenten och värden installeras om. Planen nekar WAN på kortet som dirigenten når värden på, vilket fångar den vanligaste förväxlingen. |
| "dirigenten installerades med adressen …, som inte ligger i …" | Svaret på nätfrågan innehåller inte maskinerna. Ta förslaget, som är nätet från installationen. |
| "… har adressen …, som routern ska ha" (eller en tjänst eller DHCP) | Dirigent eller värd installerades med .1, .10–.21 eller en adress i DHCP-intervallet. Installera om den maskinen med .2 respektive .3. |
| Datorer får ingen adress | Sitter de på den nya switchen? Finns ett annat DHCP (en 4G-router, det gamla nätet) på samma switch? |
| "{tjänst} startar inte. Sista raderna i loggen …" | Läs loggraderna i felet, eller hela loggen på sidan Datorer. Vanligaste orsaken är att en adress i .10–.21 redan används av något annat på switchen. |
| Internet fungerar inte för datorerna | WAN-kortet har ingen adress från internetleverantören. Testa kabeln i en vanlig dator. Statisk WAN-adress stöds inte än. |

## Microsoft 365

| Symptom | Orsak och åtgärd |
|---|---|
| "dirigenten når inte Microsoft" | Dirigenten saknar routerns adress (.1) som gateway och DNS, eller routern har inget internet via WAN-kortet. Rätta och tryck **Försök igen**. |
| "inloggningen är inte bekräftad av Microsoft än" | Koden är inte inskriven eller behörigheterna inte godkända för hela organisationen. |
| "posten syns inte hos Microsoft än" | DNS-ändringen har inte slagit igenom. Vänta några minuter och svara igen. |
| Användarna kommer inte in i M365 med passkey hemifrån | Inloggningstjänsten nås bara internt; de måste ha VPN uppe. Den globala administratören på onmicrosoft.com kan stänga av federationen. |

## Windows

| Symptom | Orsak och åtgärd |
|---|---|
| Datorn startar inte från nätverket | Secure Boot på, eller PXE avstängt i firmware. |
| Nedladdningen av ISO:n misslyckas | Länken från Microsoft gäller ett dygn. Hämta en ny och svara igen. |
| "domänkontrollanten svarar inte" | Samba AD:s första start tar någon minut. **Försök igen**. |
| Användaren kan inte logga in på en Samba AD-dator | Lösenordet byts i katalogen och synkas varje minut. Vänta en minut efter ett nytt lösenord. |
| Inga Windows-VM:ar installeras | Värden saknar virtualisering (VT-x/AMD-V i firmware). |
| En dator har *fel* i kolumnen VPN | Felet står i kolumnen Fel. *WireGuard för Windows är inte installerat ännu* går över efter nästa incheckning på kontoret. Kommer tunneln inte upp hemifrån: kontrollera att UDP 51820 når routern och att adressen i VPN-steget är den publika. |
| En dator säger *uppe* fast den sitter på kontoret | Datorn hittar inte klienthanteringen på dess LAN-adress. Kontrollera att klienthanteringen är igång; agenten frågar igen inom tio minuter. Tunneln fungerar även på kontoret, men trafiken tar en omväg genom routern. |
