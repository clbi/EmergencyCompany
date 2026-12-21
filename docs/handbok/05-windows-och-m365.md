# 5. Windows och Microsoft 365

Båda är frivilliga. Utan dem får företaget nät, inloggning, chatt, valv, VPN, Wi-Fi, filserver och loggning.

## Microsoft 365

Dirigenten skapar inte tenanten och köper inga licenser. Det gör en människa hos Microsoft. Resten (domän, användare, licenser, Teams och SharePoint) gör dirigenten via Microsoft Graph med en egen appregistrering. Bakgrund: [ADR 0010](../adr/0010-m365-som-tillval.md) och [ADR 0011](../adr/0011-m365-inloggning-med-passkey.md).

Valet *Microsoft 365 eller inte* görs tidigt. Tenanten och inloggningen hos Microsoft kommer först när steget **Brandvägg och router** är klart och dirigenten når internet genom routern. Står steget **Microsoft 365: anslut tenanten** på "väntar tills dirigenten når internet" en stund efter att routern är klar: kontrollera att dirigenten har routerns adress (.1) som gateway och DNS (se [kapitel 2](02-installation.md)). Efter tio minuter utan kontakt misslyckas steget med ett fel som säger detsamma; rätta och tryck **Försök igen**.

Frågorna:

1. **Ska företaget använda Microsoft 365?** *Nej* hoppar över allt nedan och gör att Windows ansluts till Samba AD.
2. **Vad heter företagets Microsoft 365-tenant?** Till exempel `foretaget.onmicrosoft.com`. Finns ingen tenant: skapa en på microsoft.com/microsoft-365/business och köp licenser (Business Premium ger även Intune). Tenanten kan vara den gamla om den inte är komprometterad; annars en ny.
3. **Logga in i Microsoft 365 som global administratör.** Öppna adressen som visas på valfri dator eller telefon, skriv koden och logga in med tenantens globala administratör. Godkänn behörigheterna för hela organisationen. Rutan försvinner av sig själv; tryck *Jag har loggat in* om den inte gör det.
4. **Lägg in en TXT-post hos er DNS-leverantör.** Microsoft vill se att företaget äger domänen. Lägg in posten där domänens publika DNS sköts och svara *Posten är inlagd*. Det kan ta några minuter innan Microsoft ser den.
5. **Lägg in Microsofts DNS-poster.** MX, SPF, autodiscover och Entra-posterna. Posterna finns också på sidan **Microsoft 365**. Gamla MX- och SPF-poster ska ersättas. *Jag gör det senare* går bra, men e-posten kommer inte fram förrän de finns.
6. **Vilken licens ska användarna få?** Alla aktiva användare i katalogen får den. Utan licens får de konton men ingen e-post eller Teams.
7. **I vilket land används licenserna?** `SE`.
8. **Ska användarna logga in i Microsoft 365 med sin passkey?** *Ja* federerar domänen till företagets inloggningstjänst: alla loggar in på samma sätt överallt och har inga lösenord hos Microsoft. Inloggningstjänsten nås bara på kontoret och via VPN, så hemifrån måste VPN:et vara uppe. Administratören på onmicrosoft.com-domänen loggar alltid in hos Microsoft och kan stänga av federationen om inloggningstjänsten slutar fungera. *Nej* ger startlösenord hos Microsoft; de skrivs ut på sidan Microsoft 365.

Sidan **Microsoft 365** visar tenant, DNS-poster, användare och team och har knappen *Synka användare och team nu*. Användare synkas från katalogen; en användare som tas bort ur katalogen spärras i M365.

## Windows

[![Så installeras och ansluts datorerna](klientflode.svg)](klientflode.svg)

Bakgrund: [ADR 0003](../adr/0003-windows-anslutning.md) och [ADR 0008](../adr/0008-windows-klienter.md).

### Anslutning

**Hur ska Windows-datorerna anslutas?**

- **Samba AD**: en egen Windows-domän, `ad.<domän>`, med användarna från katalogen. Datorerna ansluts automatiskt vid installationen. Lösenord byts i katalogen (GUI:t), inte i Windows. Enda valet om M365 inte används.
- **Entra ID**: Microsofts molnkatalog. Användaren loggar in med sitt jobbkonto första gången datorn startar, och datorn ansluts då. Kräver M365.

### Installationsmedium

**Ska värden ladda ned Windows 11 från Microsoft?** Windows får inte ligga på USB-minnet, men värden kan ladda ned ISO:n (6–7 GB) själv om den har internet:

- **Windows 11 (engelska, kräver licens)**: vanlig Windows 11 Pro på engelska (en-GB); tangentbord, format och tidszon blir svenska. Varje dator behöver en licens för att aktiveras. Länken hämtas från Microsofts nedladdningssida på samma sätt som skriptet Fido, och det kan sluta fungera när Microsoft ändrar sidan eller spärrar hämtningen.
- **Windows 11 Enterprise Evaluation (engelska, 90 dagar)**: från Microsofts Evaluation Center. Behöver ingen licens men slutar fungera 90 dagar efter installationen. Finns inte på svenska; Windows blir engelskt men tangentbord, format och tidszon blir svenska. En nödlösning, inte för drift.
- **Nej, jag anger ISO:n själv**: se nästa fråga.

Misslyckas nedladdningen kommer nästa fråga ändå, så att du kan ange ISO:n själv.

**Var finns Windows 11-mediet (ISO)?** Svara med något av:

- nedladdningslänken från microsoft.com/software-download/windows11 (`https://…`, gäller ett dygn), eller
- en sökväg på värden, till exempel `/media/usb/Win11_24H2_Swedish_x64.iso`, om ISO:n ligger på ett andra USB-minne i värden, eller
- `hoppa över` om inga Windows-datorer ska installeras nu.

Värden laddar ner och packar upp mediet. Det tar en stund.

### Fysiska datorer via nätverket

När steget **Windows: nätverksinstallation** är klart:

1. Koppla datorn till den nya switchen.
2. Stäng av **Secure Boot** i datorns firmware (iPXE är inte signerat av Microsoft). Det kan slås på igen efteråt.
3. Starta från nätverket (PXE, ofta F12).
4. **Allt på datorns disk raderas.** Datorn installeras utan frågor, får namnet `PC-0001`, `PC-0002` …, ansluts enligt valet ovan och registreras i klienthanteringen. Räkna med 20–40 minuter.

### Virtuella datorer

**Hur många Windows-datorer ska installeras som VM:ar?** 0–20. Varje VM får 4 GB minne, 2 processorer och 64 GB disk på värden. Kräver virtualisering i värdens processor; annars hoppas steget över.

### Klienthantering

`https://klient.<domän>` håller datorerna uppdaterade (Windows Update installeras automatiskt kl. 03) och installerar socd-agenten så att datorernas loggar hamnar i socd. Datorerna granskar sig också själva med CCCP varje dygn och skickar rapporten till `https://cccp.<domän>`. Datorerna syns på sidan **Datorer** i dirigentens GUI med namn, Windows-version, senaste incheckning, adress, om socd-agenten är installerad, när senaste CCCP-rapporten skickades, vilka program som installerats och fel. En dator som inte checkat in på en halvtimme markeras röd.
