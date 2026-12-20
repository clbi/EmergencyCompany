# 10. Microsoft 365 som tillval via Microsoft Graph

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

## Sammanhang

Företaget kan välja Microsoft 365 för e-post, Teams och SharePoint, och då ansluta Windows-datorerna till Entra ID ([ADR 0003](0003-windows-anslutning.md)). En tenant och licenser kräver avtal och betalning hos Microsoft och kan inte skapas automatiskt. Allt därefter går att göra med Microsoft Graph.

## Beslut

- Planen frågar tidigt om M365 ska användas (`m365.val`). Svarar teknikern nej blir M365-stegen klara direkt.
- Teknikern skapar tenanten och köper licenser själv. GUI:t länkar till Microsofts sida och föreslår Microsoft 365 Business Premium, som också ger Intune. Teknikern skriver in tenantens namn (`foretaget.onmicrosoft.com`), som kontrolleras mot Microsofts inloggning.
- Dirigenten loggar in med **enhetskod** som global administratör, med Microsoft Graph PowerShells publika klient-ID. Koden visas som en fråga i GUI:t som försvinner av sig själv när inloggningen är klar. Inloggningen används bara för att skapa en egen **appregistrering** ("EmergencyCompany dirigent") med programbehörigheter och administratörens medgivande, och en klienthemlighet som gäller i två år. Allt annat görs med appens egen token, så att synken fungerar utan administratören.
- Appens behörigheter: `Organization.Read.All`, `Domain.ReadWrite.All`, `User.ReadWrite.All`, `LicenseAssignment.ReadWrite.All`, `Group.ReadWrite.All` och `Sites.Read.All`.
- Företagets domän läggs till i tenanten. Teknikern lägger in Microsofts TXT-post hos domänens DNS-leverantör; frågan godtas först när Microsoft har verifierat domänen. Domänen blir standarddomän med tjänsterna e-post, Teams och Intune.
- Microsofts DNS-poster (MX, SPF, autodiscover, Teams-SRV, samt `enterpriseregistration` och `enterpriseenrollment` för Entra-anslutning) visas i GUI:t för den publika DNS:en och läggs också in i den **interna DNS:en**, som är auktoritativ för företagets domän inifrån.
- **Katalogen är sanningskällan.** Varje användare blir `uid@domän` i tenanten med samma namn, inaktiverade användare blir inaktiverade, och alla aktiva får den licens teknikern valt. Nya konton får ett startlösenord som måste bytas vid första inloggningen; startlösenorden visas och kan skrivas ut på GUI:ts sida Microsoft 365. Konton som tas bort ur katalogen tas inte bort i tenanten, utan markeras på sidan.
- Ett team (Microsoft 365-grupp med Teams och SharePoint-webbplats) skapas för hela företaget (`alla@domän`) och ett per grupp i katalogen utom `admins`. Den globala administratören blir ägare, eftersom Teams kräver en ägare. Medlemmar läggs till men tas aldrig bort.
- GUI:ts sida Microsoft 365 visar läget och kan synka användare och team igen när katalogen ändrats.
- Klienthemligheten sparas bland dirigentens hemligheter och i valvet under `tjanster/m365/`.

## Konsekvenser

- Lösenorden i M365 är separata från katalogens. Ersatt av [ADR 0011](0011-m365-inloggning-med-passkey.md): användarna kan logga in i M365 med passkey via identitetstjänsten, och konton som tas bort ur katalogen spärras.
- Synken går bara från katalogen till tenanten, och bara när planen körs eller någon trycker på synka. En återkommande synk kan läggas till senare.
- Autopilot och provisioneringspaket för Entra-anslutna Windows-datorer ingår inte här.
- Allt mot Microsoft testas mot en falsk tenant i minnet (`internal/m365/m365test`). Ett första prov mot en riktig tenant behöver en människa med en testtenant.
