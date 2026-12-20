# 12. Exportpaket ur befintlig miljö

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

## Sammanhang

Att bygga upp företaget från ett blankt papper går fort tekniskt, men att samla ihop vilka användare och grupper som fanns, vilka interna namn program använder och hur nätet såg ut tar lång tid när den gamla miljön är krypterad. Claes vill ha ett program som tar ut detta i förväg, till exempel användare ur Entra ID eller AD och DNS.

## Beslut

- Ett eget kommando, `ec-export`, i samma Go-modul. Det byggs för Windows, Linux och Mac (`make export`) eftersom det oftast körs på en Windows-dator i domänen.
- Källor: Active Directory över LDAPS (Kerberos som inloggad användare på Windows, annars konto och lösenord), Entra ID via Microsoft Graph med enhetskod och Graph PowerShells publika klient-ID (som i [ADR 0010](0010-m365-som-tillval.md), men bara `Directory.Read.All`), Windows DHCP via `Export-DhcpServer`-filen, och DNS. AD-integrerade zoner läses direkt ur LDAP (attributet `dnsRecord`) eftersom zonöverföring ofta är avstängd i AD; andra DNS-servrar läses med AXFR.
- Resultatet är ett **exportpaket**: en zip-fil med en JSON-fil per sorts uppgift, `anvandare.csv` i formatet som GUI:ts CSV-import redan läser, och `rapport.txt` med en checklista över det som måste samlas in för hand. Manifestet har förslag till planens första frågor (`foretag.namn`, `foretag.doman`, `natverk.subnat`).
- Paketet kan krypteras med en lösenfras: scrypt (N=2^15) och AES-256-GCM, i ett eget enkelt format (`.ecx`). Ingen extern krypteringsapplikation behövs.
- Användarnamnet blir `sAMAccountName` (eller `onPremisesSamAccountName`, annars början av UPN) med gemener och utan diakritiska tecken, så att samma person får samma namn från AD och Entra ID och posterna kan slås ihop. Går det inte används förnamn.efternamn som i CSV-importen.
- Domain Admins (RID 512) blir gruppen `admins`, som ger administratörsrätt i den nya miljön. Andra inbyggda grupper och konton markeras `system` och importeras inte.
- Inga hemligheter exporteras: inga lösenordshashar, BitLocker-nycklar, LAPS-lösenord eller certifikat. Den gamla miljön betraktas som röjd.

## Konsekvenser

- Dirigenten behöver läsa paketet: förslag till frågorna, användare och grupper till katalogen och DNS-poster till den interna DNS:en. Det görs i ett eget steg efter denna ADR. Fram till dess kan `anvandare.csv` läsas in på sidan Användare.
- AD- och Graph-delarna är testade mot falska källor, inte mot en riktig domän eller tenant. Ett första prov behöver en människa med en testdomän.
- Paketet blir inaktuellt; rutinen är att köra exporten varje månad. Schemaläggning lämnas åt företaget (Schemaläggaren i Windows).
