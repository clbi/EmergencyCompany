# 9. Miljön som kod

Hela företagets önskade miljö står i en fil, `foretaget.yaml`, i ett git-repo som dirigenten håller: företaget och domänen, nätet, användare och grupper, DNS-poster, brandväggens öppningar och backupens klockslag. Filen innehåller inga hemligheter; de ligger i valvet. Besluten bakom står i [ADR 0022](../adr/0022-miljon-som-kod.md), och fälten i [docs/foretaget.schema.json](../foretaget.schema.json).

## Var man ändrar

Det går att ändra på två sätt, och båda hamnar i samma repo:

- **I dirigentens GUI**, som vanligt. Varje lyckad ändring blir en commit med den inloggade som författare. Det planen själv ändrar står på *Dirigenten*.
- **I filen**, på git-servern `https://git.<domän>`. Logga in med ditt vanliga konto (passkey); du måste vara med i gruppen `admins`. Repot heter `foretaget/miljo`.

Sidan **Miljön** i GUI:t visar filen, historiken och avstämningarna. **Backa** gör en ny commit med filen som den var då.

## Avstämningen

Varje gång `main` ändras stämmer dirigenten av: den jämför den nya filen med den senast avstämda och kör om bara de steg i planen som berörs, till exempel *Katalogens användare och grupper* när en användare lagts till, eller DNS när en post ändrats. Läget syns under *Avstämning* på sidan Miljön.

Domänen (`foretag.doman`), nätet (`natverk.subnat`) och Windows-anslutningen (`windows.anslutning`) är **fasta**: när de väl är satta kan de inte ändras i en körande miljö utan att installera om. En sådan ändring avvisas, och larmet *Avstämningen mot foretaget.yaml misslyckades* kommer i socd. Backa då till versionen innan på sidan Miljön.

## Pull requests

Ändra helst i en egen gren och öppna en pull request mot `main` på git-servern. Dirigenten granskar den direkt och skriver en kommentar med:

- om filen är giltig (fel i schemat står med rad);
- vilka ändringar den gör, i klartext;
- vilka steg som körs om när den mergas;
- om den rör ett fast fält och därför inte går att merga.

Granskningen är också en statuskontroll (*dirigenten*) som måste vara grön innan `main` tar emot mergen. Ändrar någon i GUI:t under tiden görs GUI-ändringen om ovanpå `main`. Krockar de (samma fält ändrat på båda ställena) vinner git-servern, och larmet *En ändring i dirigentens GUI krockade …* talar om vilken GUI-ändring som måste göras om.

En push direkt till `main` är spärrad för alla utom dirigenten. Varje mergad ändring loggas, och socd visar *{användare} ändrade miljön på git-servern*.

## Avvikelser

Dirigenten kontrollerar varje timme, och efter varje avstämning, att miljön är som filen säger: katalogens användare och grupper, brandväggen på routern, att tjänsterna kör och att DNS-posterna svarar rätt. Det som skiljer visas på sidan **Avvikelser** och larmas i socd som *Avvikelse från foretaget.yaml*. Dirigenten rättar inte av sig själv; du väljer:

- **Rätta** gör miljön som filen igen: kör om det berörda steget eller startar om tjänsten.
- **Ta in i repot** gör det nuvarande läget till det önskade, med en commit i ditt namn. Det går bara för sådant som står i filen, till exempel en användare som lagts till direkt i katalogen.

En avvikelse i brandväggen betyder att någon ändrat reglerna förbi dirigenten. Ta det på allvar: Rätta, och utred vem som var inne på routern (se larmen för SSH och sudo).

## Bygga upp miljön från en fil

Har du en `foretaget.yaml` från tidigare, till exempel ur ett miljörepo från en annan installation, kan miljön byggas från den. Planen frågar då bara om det som inte står i filen, och användare, grupper och DNS-poster läggs upp av planens steg.

- **USB-minnet:** lägg filen med namnet `foretaget.yaml` i roten på USB-minnets synliga partition (den som syns när minnet sätts in i en vanlig dator) innan du installerar dirigenten. Dirigenten läser in den en gång, första gången den startar. En fil som inte går att läsa in larmas i socd; rätta filen och läs in den i GUI:t i stället.
- **Exportpaketet:** `ec-export -foretaget foretaget.yaml …` tar med filen i paketet, och den läses in när paketet läses in på sidan Exportpaket.
- **GUI:t:** *Läs in en foretaget.yaml* längst ned på sidan Miljön. Gör det innan du svarar på planens första frågor.

Domänen och nätet i filen används bara om de inte redan är satta. Står det något annat i filen än det miljön installerats med avvisas filen, eftersom det kräver en ny installation.

**Återställning från backup** behöver inget av det här: miljörepot ingår i dirigentens backup och kommer tillbaka med hela historiken. Planens svar hämtas ur filen när dirigenten startar.

Efter att planen är klar ska en ny avstämning inte ändra något, och sidan Avvikelser ska vara tom. Det kontrolleras också i testet av hela återställningen (`image/e2e`).
