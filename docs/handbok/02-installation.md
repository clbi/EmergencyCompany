# 2. Installera dirigent och värd

Båda maskinerna installeras från samma USB-minne. Installera **värden först**: dirigenten letar efter värdar på nätet så fort planen kommit till steget Para ihop värd, och värden visar sin parningskod när den startat.

## Koppla upp

```
internet ── WAN-kort [ värd ] LAN-kort ── switch ── dirigent
                                             └──── företagets nya datorer, accesspunkter
```

- Värdens ena kort går mot internet (WAN), det andra till den nya switchen (LAN).
- Dirigenten sitter på samma switch.
- Inget från det gamla nätet kopplas in på switchen.

## Bestäm adresserna först

Installationsprogrammet frågar efter statiska adresser innan GUI:t frågar efter IP-nätet. Dirigent och värd ska ligga **i samma nät**, och det nätet blir den nya miljöns nät: planen föreslår det och nekar ett nät som inte innehåller båda maskinerna, eller där någon av dem har routerns, tjänsternas eller DHCP:s adresser.

Med nätet `10.20.0.0/24` blir adresserna:

| Vad | Adress |
|---|---|
| Router (sätts av planen) | 10.20.0.1 |
| Värd | 10.20.0.2/24 |
| Dirigent | 10.20.0.3/24 |
| Tjänsterna (sätts av planen) | 10.20.0.10–10.20.0.21 |
| DHCP till datorer | 10.20.0.100–10.20.0.249 |

![Nätverkskarta med alla adresser i 10.20.0.0/24](natverkskarta.svg)

Kartan visar vilken tjänst som har vilken adress, VPN-nätet och vad som ligger på internetsidan.

Använd inte .4–.99 till annat än fasta adresser du själv håller reda på (skrivare, accesspunkter).

## Installationsprogrammet

Starta maskinen från USB-minnet (ofta F12, F11 eller Esc för startmenyn). Installationsprogrammet visas direkt på skärmen.

Först söker det i upp till 30 sekunder efter en nyare version på internet. Om det finns en, och den är signerad av projektet, frågar det om den ska installeras i stället för USB-minnets version; svara Enter (ja). Den hämtas under installationen (knappt 2 GB). Utan internet, eller om hämtningen misslyckas, installeras USB-minnets version.

**Samma version på alla maskiner.** Värden har internet via WAN-kortet och får därför den nya versionen, medan dirigenten oftast inte har det. Koppla dirigenten till internet under installationen (till exempel med värdens WAN-kabel, innan värden installeras), eller skriv om USB-minnet med den senaste releasen. Versionen står överst i installationsprogrammet och i sammanfattningen.

Frågorna:

1. **Vilken roll ska maskinen ha?** *Dirigent* visar gränssnittet och bygger upp miljön. *Värd* kör företagets tjänster och virtuella maskiner.
2. **Vilken disk ska systemet installeras på?** Allt på disken raderas. USB-minnet visas inte i listan.
3. **Värdnamn.** Förslaget är `dirigent` respektive `vard1`. Bara a–z, 0–9 och bindestreck.
4. **Hur ska maskinen få sin IP-adress?** Välj **Statisk adress**. Nätet har ingen DHCP förrän planen startat den.
5. **Adress med prefix**, **Gateway** och **DNS-server**, se tabellen nedan. Förslagen i hakparentes följer tabellen; tryck Enter för att ta dem. Skriv `-` för att lämna gateway eller DNS tom på dirigenten.
6. **Vilket nätverkskort går till företagets nya nät (LAN)?** Frågas bara om maskinen har flera kort. Övriga kort får adress via DHCP, så värdens WAN-kort får sin adress från internetleverantören.
7. **Sammanfattning.** Skriv `JA` (versaler) för att installera.

| | Värd | Dirigent |
|---|---|---|
| Adress | `10.20.0.2/24` | `10.20.0.3/24` |
| Gateway | lämna tomt (vägen ut går via WAN-kortet), föreslås | `10.20.0.1` (routern), föreslås |
| DNS-server | lämna tomt, föreslås | `10.20.0.1`, föreslås |
| LAN-kort | kortet som går till switchen | frågas inte om den bara har ett kort |

Dirigenten behöver gateway och DNS för att nå internet när routern är igång, till exempel för Microsoft 365.

När kopieringen är klar: **ta ut USB-minnet** och tryck Enter. Maskinen startar om från disken.

Tips: titta på länklamporna eller dra ur en kabel i taget för att se vilket kort som är vilket. Korten visas med namn som `enp1s0` och MAC-adress.

## Efter omstart

**Värden** visar en ruta med sin **parningskod** (sex siffror) på konsolen. Låt skärmen stå på tills dirigenten har parat ihop den. Efter fem fel koder visar värden en ny kod.

**Dirigenten** startar GUI:t i helskärm på sin egen skärm, redan inloggat. Från en annan dator på samma switch når du GUI:t på `http://10.20.0.3:8080`. Där frågar det efter en **inloggningskod** på åtta siffror. Koden och adressen står på dirigentens konsol: tryck **Ctrl+Alt+F1** för att se den och **Ctrl+Alt+F7** för att komma tillbaka till GUI:t.

GUI:t går över HTTP. Använd det bara från det nya, rena nätet.

## Om du gör fel

Börja om genom att starta från USB-minnet igen och installera på nytt. Dirigentens tillstånd (svar, hemligheter, certifikat) försvinner då, så gör det bara innan planen har kommit långt. En ominstallerad värd måste paras ihop igen.
