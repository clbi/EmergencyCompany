# 7. Larm i socd

socd ([ADR 0009](../adr/0009-socd-tar-emot-alla-loggar.md)) tar emot loggar från dirigenten, värdarna, alla tjänster och Windows-datorerna, och larmar enligt grundreglerna i `internal/services/socd/rules/`. Webbgränssnittet finns på `https://soc.<domän>`; lösenordet ligger i valvet under *socd (loggar och larm)*. Lägg till en passkey efter första inloggningen.

Accesspunkter och switchar som bara klarar okrypterad syslog skickar till `soc.<domän>` på UDP 514.

Egna regler läggs i `/data/rules/` bredvid grundreglerna och lämnas orörda vid uppdateringar.

## Larmen och vad du gör

| Allvar | Larm | Vad du gör |
|---|---|---|
| kritisk | **{användare} döper om eller tar bort väldigt många filer på filservern** | Det är så ransomware ser ut. Inaktivera kontot under Användare direkt och koppla bort datorn som står i larmets loggrader (klient) från nätet tills det är utrett. |
| kritisk | **Lösenordsspray mot inloggningstjänsten** | Många konton provas med vanliga lösenord. Se källadressen i loggraderna; kommer den inifrån är en dator smittad. |
| kritisk | **Passkey för {användare} kan vara kopierad** | Ta bort passkeyn och låt användaren skapa en ny. |
| hög | **{användare} har blivit administratör** | Kontrollera att det var avsiktligt. Ta annars bort personen ur `admins`. |
| hög | **Valvet nekade {klient} åtkomst till {sökväg}** | En tjänst eller ett program försökte läsa en hemlighet det inte har rätt till: felkonfiguration eller stulet certifikat. |
| hög | **Många misslyckade inloggningar för {användare}** | Kontot låses tillfälligt. Fråga användaren. |
| hög | **Många misslyckade inloggningar på filservern för {användare}** | Ofta ett gammalt sparat lösenord i Windows. Annars gissning. |
| hög | **Många misslyckade inloggningar i katalogen för {namn}** | Fel lösenord direkt mot LDAP, från ett program eller någon på nätet. |
| hög | **Fel lösenord för tjänstekontot {namn}** | Tjänstekontona används bara av EmergencyCompanys tjänster. Någon annan försöker använda kontot. |
| hög | **Många fel inloggningskoder till dirigenten** | Någon provar koder mot dirigentens GUI. Koden står bara på dirigentens skärm. |
| hög | **Många misslyckade inloggningar i socd från {adress}** | Någon gissar lösenordet till socd. |
| hög | **En tjänst kunde inte startas på {värd}** | Se planen och [Felsökning](08-felsokning.md). |
| hög | **SSH-bruteforce mot {värd}** / **Ny lokal användare på {värd}** | Ska inte hända på en värd. Utred som intrång. |
| hög | **Omstarten av {värd} i underhållsfönstret misslyckades** | Maskinen kom inte tillbaka efter omstarten söndag 05.00, och underhållet avbröts. Kontrollera maskinen på plats; välj den förra posten i startmenyn om den nya inte startar. |
| hög | **Uppdateringen av {tjänst} på {värd} misslyckades** | Tjänsten fick en ny avbild eller version i underhållsfönstret men startade inte. Läs tjänstens logg på sidan Datorer. |
| hög | **Avvikelse från foretaget.yaml: {id}** | Miljön skiljer sig från filen, till exempel brandväggen eller katalogen ändrad förbi dirigenten. Se sidan Avvikelser och [Miljön som kod](09-miljon-som-kod.md#avvikelser). |
| hög | **foretaget.yaml på USB-minnet kunde inte läsas in** | Rätta filen och läs in den på sidan Miljön, eller svara på planens frågor som vanligt. |
| hög | **Avstämningen mot foretaget.yaml ({commit}) misslyckades** | En ändring i filen gick inte att genomföra, eller rörde ett fast fält. Se sidan Miljön; backa om det behövs. |
| medel | **{användare} ändrade miljön på git-servern ({commit})** | Information om att `main` ändrats. Kontrollera att det var avsiktligt. |
| medel | **En ändring i dirigentens GUI krockade med en ändring på git-servern** | Git-servern vann. Gör om GUI-ändringen som larmet nämner. |
| medel | **{värd} har inte fått säkerhetsuppdateringar på tre dygn** | Oftast saknas internet. Se sidan Datorer och `/var/log/unattended-upgrades/` på maskinen. |
| medel | **{användare} försökte logga in i dirigenten utan att vara administratör** | Ofarligt om det var en nyfiken användare. |
| medel | **Ny SSH-inloggning** / **Fel lösenord till sudo på {värd}** | Kontrollera vem som var inne. |
| medel | **Gruppen {grupp} togs bort** | Kontrollera att det var avsiktligt; utdelningen på filservern försvinner också. |
| medel | **Många nekade Wi-Fi-inloggningar från {enhet}** | En enhet med gammalt lösenord, eller någon som gissar. |
| medel | **RADIUS får paket med fel hemlighet från {klient}** | En accesspunkt med fel hemlighet, eller någon som utger sig för att vara en. Jämför med valvet. |
| medel | **DHCP har inga lediga adresser** | Fler enheter än .100–.249 räcker till, eller något som ber om adresser i en loop. |
| låg | **Användaren {användare} togs bort** / **{användare} lade till VPN-enheten {enhet}** | Information. |
| info | **Ny passkey för {användare}** | Väntat när någon loggar in första gången. |
