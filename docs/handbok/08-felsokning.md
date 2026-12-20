# 8. Felsökning

## Allmänt

- Ett misslyckat steg visar felet i GUI:t. Rätta orsaken och tryck **Försök igen**. Steg som beror på det startar när det blir klart.
- Dirigenten sparar svar och tillstånd. En omstart av dirigenten eller värden gör inget; planen fortsätter.
- Ett svar kan inte ändras efteråt ([#103](https://github.com/clbi/EmergencyCompany/issues/103)). Ett fel i domännamn, nät eller nätverkskort kräver att dirigent och värd installeras om. Läs igenom svaret innan du skickar det.
- När socd är igång finns alla loggar där, sökbara, även från uppbyggnaden (de buffras tills socd svarar).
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
| LAN och WAN förväxlade | Datorerna får ingen adress och internet når inte ut. Svar kan inte ändras i GUI:t, så dirigenten och värden måste installeras om ([#103](https://github.com/clbi/EmergencyCompany/issues/103)). Kontrollera korten noga innan du svarar. |
| Tjänsterna (id, chatt, …) svarar inte från dirigenten fast routern är klar | Planens nät och adresserna från installationen är olika ([#97](https://github.com/clbi/EmergencyCompany/issues/97)). Installera om dirigent och värd med adresser i samma nät och börja om. |
| Datorer får ingen adress | Sitter de på den nya switchen? Finns ett annat DHCP (en 4G-router, det gamla nätet) på samma switch? |
| "{tjänst} startar inte. Sista raderna i loggen …" | Läs loggraderna i felet, eller hela loggen på sidan Datorer. Vanligaste orsaken är att en adress i .10–.19 redan används av något annat på switchen. |
| Internet fungerar inte för datorerna | WAN-kortet har ingen adress från internetleverantören. Testa kabeln i en vanlig dator. Statisk WAN-adress stöds inte än. |

## Microsoft 365

| Symptom | Orsak och åtgärd |
|---|---|
| M365-steget misslyckas med nätverksfel tidigt | Dirigenten har inget internet förrän routern är klar. **Försök igen** när steget Brandvägg och router är klart ([#98](https://github.com/clbi/EmergencyCompany/issues/98)). |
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
