# 4. Användare, inloggning och valv

## Lägga in användarna

Sidan **Användare** fungerar så fort steget **Användarkatalog (LDAP)** är klart. Det finns tre sätt:

- **Från exportpaketet**: knappen *Hämta användarna från exportpaketet* visar en förhandsgranskning. Inaktiva konton och inbyggda konton tas inte med.
- **Från CSV**: en fil med rubrikrad, förnamn och efternamn, valfritt användarnamn, e-post och grupper. Semikolon, komma eller tab som avgränsare. Saknas användarnamn föreslås `förnamn.efternamn`.
- **En i taget**: förnamn, efternamn, användarnamn och e-post, *Skapa och generera lösenord*.

Varje ny användare får ett **startlösenord**. Lösenorden visas bara en gång. Skriv ut dem eller ladda ner listan innan du stänger rutan, och lämna över dem personligen. Inga lösenord följer med från den gamla miljön. *Nytt lösenord* på en användare ger ett nytt.

Grupper skapas längre ner på sidan. Gruppernas namn används överallt: filserverns utdelningar, Teams i M365 och behörigheter.

## Gruppen admins

Medlemmar i `admins` får logga in i dirigenten med sitt konto, blir administratörer i valvet och domänadministratörer i Samba AD. Om exportpaketet användes blir Domain Admins i den gamla miljön medlemmar i `admins`. Gå igenom gruppen: den gamla miljön ska betraktas som röjd. socd larmar varje gång någon läggs till i gruppen.

## Inloggning med passkey

Inloggningstjänsten finns på `https://id.<domän>`. Första gången loggar användaren in med användarnamn och startlösenord och erbjuds att skapa en passkey (Face ID, Touch ID, Windows Hello eller en säkerhetsnyckel). Därefter loggar de in med passkeyn i alla appar: chatten, valvet, VPN-sidan, dirigenten och, om ni valt det, Microsoft 365. Passkeys hanteras på `https://id.<domän>/konto`.

Gör det själv först: lägg in dig i `admins`, logga in på `https://id.<domän>` och skapa en passkey. Då kan du logga in i dirigentens GUI från vilken dator som helst på nätet utan inloggningskoden.

Datorn eller telefonen måste lita på företagets CA (`https://pki.<domän>/ca.crt`), annars visar webbläsaren certifikatvarningar.

## Valvet

`https://valv.<domän>` är personalens ställe för delade lösenord. Dirigenten lägger in:

- *RADIUS för Wi-Fi-accesspunkterna*: hemligheten till accesspunkterna
- *socd (loggar och larm)*: lösenordet till socd
- *CCCP-servern (reservkonto)*: kontot `admin` i CCCP, om inloggningstjänsten inte fungerar

Dirigenten sparar också tjänsternas egna hemligheter i valvet under `tjanster/`, bland annat Windows lokala administratör och Samba AD:s administratör. Medlemmar i gruppen `admins` ser dem på valvets sida under **Tjänsternas lösenord**. De kan visas och kopieras men inte ändras där, och varje visning ger ett larm i socd (*{användare} visade tjänstelösenordet …*). Valv som startades före den här ändringen visar dem efter att steget Hemlighetsvalv körts om.

Lägg själv in det du samlat in för hand: inloggning hos domänregistratorn, internetleverantören, verksamhetssystemen.
