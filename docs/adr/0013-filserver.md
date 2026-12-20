# 13. Filserver med utdelning per grupp

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

## Sammanhang

Fas 4 ska ge företaget en filserver som Windows-datorerna når med användarens inloggning. Windows-anslutningen kan vara Samba AD, Entra ID eller ingen alls ([ADR 0003](0003-windows-anslutning.md)), och Mac och Linux ska också kunna använda den. [ADR 0008](0008-windows-klienter.md) lade en gemensam utdelning och hemkataloger på Samba AD, men det finns bara när Samba AD är valt, och Samba avråder från att använda domänkontrollanten som filserver.

## Beslut

- En egen tjänst, `ec-svc filserver`, kör `smbd` som **fristående server** (inte domänmedlem) i Samba-avbilden, med `ec-svc` inmonterad. Den har en egen adress och namnet `filer.<domän>` (nästa i raden efter tjänsterna i ADR 0007 och 0009). Bara SMB 3 på port 445, ingen NetBIOS, kryptering när klienten klarar det och signering krävs.
- **Katalogen är sanningskällan.** Tjänsten hämtar användare, grupper och NT-hashar från katalogens `/v1/sync` en gång i minuten med ett klientcertifikat (`filserver`) från dirigentens CA. Den använder `?losenord=nej`, som inte lämnar ut eller tömmer de väntande klartextlösenorden, eftersom Samba AD behöver dem för AES-nycklar.
- Användare och grupper skrivs till containerns `/etc/passwd` och `/etc/group` med katalogens uidNumber och gidNumber, och NT-hasharna till Sambas `smbpasswd`-fil. Inga lösenord kan sättas eller bytas på filservern. Avstängda användare kan inte logga in. Den senaste synken sparas i `/data`, så filservern fungerar efter en omstart även om katalogen inte svarar.
- **Utdelningar:** en per grupp i katalogen med samma namn (`\\filer.<domän>\ekonomi`), bara för gruppens medlemmar; `gemensam` för alla; och `hem`, som visar varje användares egen katalog. Rättigheterna är vanliga Unix-rättigheter: gruppkataloger är `2770` med gruppen som ägare och `force group`, så att alla i gruppen kan ändra varandras filer. Administratörer får inte automatiskt åtkomst till alla grupper; de läggs till i gruppen i katalogen som alla andra.
- En grupp som tas bort försvinner som utdelning, men filerna ligger kvar på disk. Samma sak för hemkataloger. Grupper med reserverade namn (`gemensam`, `hem`, `personal` och systemets egna grupper) blir inga utdelningar.
- **Samma inloggning oavsett Windows-anslutning.** En fristående Samba-server bortser från domännamnet vid NTLM-inloggning och kontrollerar bara användarnamn och NT-hash, som är samma som i katalogen och i Samba AD. Därför:
  - AD-anslutna datorer ansluter med den inloggade användaren utan fråga. Kerberos fungerar inte (filservern finns inte i AD), så Windows går över till NTLMv2.
  - Entra-anslutna och fristående datorer får en inloggningsruta första gången. Användaren anger sitt användarnamn från katalogen och lösenord och kan spara dem.
  - Mac och Linux ansluter till `smb://filer.<domän>/<utdelning>` med samma uppgifter.
- **Loggning till socd:** smbd skriver inloggningar som JSON (`auth_json_audit`) och filändringar via `full_audit` (anslutning, ny mapp, omdöpning, borttagning). Tjänsten gör om dem till loggrader (`inloggning`, `misslyckad inloggning`, `nekad åtkomst till utdelning`, `fil omdöpt`, `fil borttagen`, `mapp skapad`) som värdagenten skickar till socd ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)). Två grundregler larmar på många misslyckade inloggningar och på ett konto som döper om eller tar bort hundratals filer på fem minuter, vilket är hur ransomware ser ut på en filserver.
- När filservern finns kör planen Samba AD utan egna utdelningar (`fileServer: false`), så att det bara finns en `gemensam`.

## Konsekvenser

- NTLM måste vara tillåtet på klienterna. Det är standard i Windows 11. Om Microsoft stänger av NTLM, eller om företaget vill ha Kerberos, får filservern bli domänmedlem i Samba AD (winbind) när Samba AD är valt. Det är en senare ändring.
- Användare som fick sitt lösenord innan katalogen började spara NT-hashar kan inte logga in på filservern förrän lösenordet sätts igen. Tjänsten loggar vilka det gäller.
- Windows visar Unix-rättigheter i fliken Säkerhet, och ändringar där har ingen verkan. Behörighet styrs bara med grupper i katalogen.
- Hemkatalogernas storlek begränsas inte.
- I små nät (/27) flyttas DHCP-intervallets början upp så att tjänsternas adresser aldrig ligger i det.
- Integrationstestet (`-tags filserverintegration`) kör riktig smbd och smbclient i Samba-avbilden och provar inloggning med AD-domännamn, gruppbehörigheter, hemkataloger, avstängda användare, nya grupper och bytt lösenord utan omstart.
