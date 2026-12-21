# 22. Miljön som kod

Status: beslutad. Claes: "för att underhålla miljön som kod, hur gör vi det på bästa sätt?" och "om fler ska hjälpa till efter dirigenten är i gång borde vi inte ha en enkel git server som vi kan deploya ut förändringarna med?" Claes har valt tre saker. GUI:t och filen ska båda kunna ändra miljön. Vi ska ha en egen git-server i miljön. Avvikelser ska larmas och rättas med ett klick. Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

I dag finns det som beskriver företagets miljö på flera ställen i dirigentens tillståndskatalog `/var/lib/emergencycompany/dirigent`. Svaren på planens frågor ligger i `plan.json`. Det som ändras i GUI:t efteråt ligger i ett tiotal andra filer: `katalog.json`, `hosts.json`, `m365.json`, `backup.json`, `backupdiskar.json`, `exportpaket.json` med flera. Hemligheterna ligger i `hemligheter.json`.

Planens steg är idempotenta, och ett svar kan ändras med `plan.ChangeAnswer` så att steget som ställde frågan körs om. Om ett annat steg redan har kört klart med svaret går det däremot inte att ändra utan att installera om. Det finns inget sätt att se vem som ändrade vad, att backa till ett tidigare läge eller att granska en ändring innan den körs. Det finns heller inget sätt att upptäcka om någon har ändrat något förbi dirigenten.

## Beslut

### Företagsbeskrivningen

- Hela den önskade miljön beskrivs i en fil, `foretaget.yaml`. Den innehåller:
  - företaget (namn och domän)
  - nätet (LAN, WAN och tjänsternas adresser)
  - värdarna och vilka tjänster som körs var
  - användare och grupper i katalogen
  - utdelningar
  - VPN-enheter
  - Windows-anslutning
  - klienthanteringens program och policyer
  - M365
  - backupschema och backupdiskar
  - de tillval som är på
- Filen har ett fält `version: 1` och ett JSON Schema i repot (`docs/foretaget.schema.json`), så att en editor kan hjälpa till och dirigenten kan avvisa fel innan något körs.
- **Inga hemligheter.** Lösenord, nycklar och återställningsnyckeln stannar i dirigentens valv och backupen. Filen nämner dem bara med namn (`hemlighet: m365.app`). Användarnas lösenord och passkeys finns aldrig i filen.
- Planens frågor, CSV-importen och exportpaketet ([ADR 0012](0012-exportpaket.md)) blir sätt att fylla i filen. Planen ställer bara de frågor som filen inte redan besvarar.

### Miljörepot och git-servern

- Filen ligger i **miljörepot**, ett git-repo. Under uppbyggnaden finns det bara på dirigenten (`/var/lib/emergencycompany/dirigent/miljo.git`).
- Planen får tjänsten **git-servern** (Forgejo, den fria grenen av Gitea) på `git.<domän>`. Den byggs från en låst version, som socd och CCCP ([ADR 0017](0017-cccp.md)). Inloggning sker med passkey via identitetstjänsten (OIDC). Den som är med i katalogens grupp `admins` får skriva i miljörepot, och alla andra får läsa.
- När git-servern är uppe skickar dirigenten repot dit. Därefter gäller `main` på git-servern. Dirigenten har ett eget konto (`dirigenten`) med en nyckel i valvet.
- Den som vill ändra något skapar en gren och en pull request. `main` är skyddad: människor får inte skicka direkt till den, bara merga en pull request. Dirigentens konto är undantaget.
- Git-serverns data och miljörepot följer med i backupen ([ADR 0014](0014-backup.md)). En spegel utanför huset, till exempel ett privat repo på GitHub, kan läggas till som tillval senare.

### Ändringar i GUI:t blir commits

- Allt som ändrar den önskade miljön i GUI:t skriver till `foretaget.yaml` och gör en commit på `main`. Författare är den inloggade administratören, och meddelandet beskriver ändringen ("Lägg till användaren anna i ekonomi"). Det gäller också svaren på planens frågor.
- GUI:t läser alltid från filen, så GUI:t och repot kan inte visa olika saker.
- Har `main` ändrats sedan dirigenten läste den, hämtar dirigenten först de nya ändringarna och gör om sin ändring ovanpå. Går det inte, för att samma rad har ändrats, avvisas ändringen i GUI:t med ett besked om vad som krockade.
- Är git-servern nere gör dirigenten sina commits i den lokala kopian och skickar dem när den är uppe igen. GUI:t visar att repot inte är i takt.

### Granskning och avstämning

- Git-servern meddelar dirigenten (webhook) när en gren eller pull request ändras. Dirigenten provar filen och sätter ett **commit-status** med resultatet. Statusen säger om filen är giltig, vilka steg som körs om, och vad som inte går att ändra utan att installera om. Det läggs också som en kommentar i pull requesten.
- När `main` ändras gör dirigenten en **avstämning**. Den jämför den nya filen med den förra och kör om de steg som påverkas, i planens beroendeordning, som en ny körning i GUI:t. Varje steg får veta vilka delar av filen det läser, så att planmotorn kan räkna ut vilka steg som påverkas. Det ersätter dagens `ChangeAnswer` med en mer allmän variant.
- Några fält går inte att ändra i en körande miljö, till exempel domänen och Windows-anslutningen. De är markerade i schemat. En pull request som ändrar dem får ett rött commit-status som förklarar varför.
- Tar avstämningen bort något, till exempel en användare eller en tjänst, så tas det bort. Data i en tjänst som tas bort raderas inte direkt. Den finns kvar i backupen och på värden i 30 dagar.
- Misslyckas ett steg stannar avstämningen, som planen gör i dag. Det syns i GUI:t och larmas i socd. Den förra versionen av filen är kvar som "senast avstämd" tills en ny avstämning lyckas.
- **Backa** i GUI:t är att välja en tidigare commit. Dirigenten skapar då en ny commit med det läget, och den stäms av som vilken ändring som helst.

### Avvikelser

- Steg som bygger något som går att ändra förbi dirigenten får en kontroll som jämför det verkliga läget med filen. Det gäller till exempel brandväggsreglerna, DNS-zonerna, katalogen, tjänsternas containrar och värdarnas nätverk.
- Dirigenten kör kontrollerna varje timme och efter varje avstämning. En **avvikelse** visas på en ny sida i GUI:t, och socd får en logghändelse med regeln `ec-avvikelse` i `rules/emergencycompany`.
- Dirigenten rättar aldrig själv. På sidan Avvikelser väljer en administratör en av två saker:
  - **Rätta.** Steget körs om så att det verkliga läget blir som i filen.
  - **Ta in i repot.** Det verkliga läget skrivs in i filen som en commit. Det går bara där kontrollen kan beskriva läget som fält i filen, till exempel en DNS-post eller en användare i katalogen.

### Bygga om från filen

- Dirigenten kan installeras med en `foretaget.yaml` i stället för att teknikern svarar på frågor. Filen kan komma från ett USB-minne, ett exportpaket eller miljörepot i en backup. Planen ställer då bara frågor om det som saknas i filen, till exempel hemligheter som inte kommer från backupen.
- Testet av hela återställningen i QEMU (`image/e2e`) får ett fall som bygger upp miljön från en `foretaget.yaml`. Fallet kontrollerar att en ny avstämning efteråt inte ändrar något.

## Följder

- Det finns en historik över alla ändringar av miljön, med vem som gjorde dem, och det går att backa.
- Flera kan hjälpa till samtidigt utan att sitta vid dirigenten. De ändrar via pull requests som dirigenten provar innan de mergas.
- Varje steg behöver deklarera vilka delar av filen det läser, och de steg som kan avvika behöver en kontroll. Det är mest arbete i steg som skrevs för en enda körning.
- Dirigentens tillståndsfiler blir kvar för det som inte är önskad miljö: stegens tillstånd, hemligheter, värdarnas certifikat och backupens status.
- Git-servern är ännu en tjänst att hålla uppdaterad, med samma rutin som socd och CCCP ([ADR 0021](0021-uppdateringar-i-drift.md)).
- Den som kan merga till `main` kan ändra hela företagets IT. Gruppen `admins` ska därför hållas liten, och alla merges loggas i socd.
