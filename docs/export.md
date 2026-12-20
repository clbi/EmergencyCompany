# Export ur befintlig miljö

EmergencyCompany bygger upp företaget från ett blankt papper. Det går mycket fortare om man i förväg, medan miljön fortfarande är frisk, har tagit ut det som tar längst tid att samla ihop efter en attack: vilka som jobbar där, vilka grupper de är med i, vilka namn och adresser som finns i nätet. Det gör `ec-export`. Resultatet är ett **exportpaket** som dirigenten läser in (se [ADR 0012](adr/0012-exportpaket.md)).

## Vad som behövs och varför

| Uppgift | Källa | Används till |
|---|---|---|
| Användare: namn, användarnamn, e-post, alias, titel, avdelning, telefon, chef, aktiv eller inte | AD, Entra ID | Katalogen (CSV-import), M365-synk |
| Grupper och medlemskap (nästlade grupper upplösta) | AD, Entra ID | Katalogen, Teams per grupp, behörigheter |
| Domain Admins | AD | Blir gruppen `admins` i den nya katalogen |
| Företagets namn, e-postdomän, M365-tenant | Entra ID, AD | Förslag till planens första frågor |
| Datorer och servrar med operativsystem | AD, Entra ID | Hur många Windows-klienter som ska installeras, vilka servrar som fanns |
| DNS-zoner med poster (A, AAAA, CNAME, MX, TXT, SRV, NS, PTR) | AD-integrerad DNS, eller zonöverföring | Interna namn som program och användare är vana vid |
| DHCP-intervall, alternativ och fasta adresser | Windows DHCP | Förslag till nätet, skrivare och andra fasta adresser |
| Domäner och licenser i M365 | Entra ID | Vilka domäner som är verifierade och vilka licenser som finns |

Det som **inte** tas med, med flit:

- Lösenord och lösenordshashar. Användarna får nya lösenord och passkeys; den gamla miljön ska betraktas som röjd.
- BitLocker-nycklar, LAPS-lösenord, certifikat och privata nycklar.
- Grupprinciper (GPO). Den nya klienthanteringen har egna policyer.
- Data (filer, e-post, databaser). Det är säkerhetskopians jobb.

Det som inte går att ta ut automatiskt står som en checklista sist i paketets `rapport.txt`: inloggning till domänregistratorn, internetleverantörens uppgifter, brandväggsregler, Wi-Fi, verksamhetssystem med licenser, skrivare, var säkerhetskopiorna finns och en kontaktlista.

## Köra ec-export

Bygg med `make export`, som ger `bin/ec-export-windows-amd64.exe` och motsvarande för Linux och Mac. Programmet ändrar ingenting i källorna och behöver bara läsrättigheter.

På en domänansluten Windows-dator, inloggad som en vanlig domänanvändare (Kerberos, inget lösenord behövs):

```powershell
.\ec-export-windows-amd64.exe -ad -dhcp-server dhcp01 -entra -krypterat
```

Från en annan dator, med ett domänkonto:

```sh
ec-export -ad -ad-server dc01.corp.exempel.se -ad-anvandare anna@corp.exempel.se -krypterat
```

Flaggorna i korthet (`ec-export -h` visar alla):

- `-ad`: Active Directory över LDAPS (port 636). Domänkontrollanten slås upp i DNS om `-ad-server` inte anges. `-ad-tls starttls` om LDAPS inte är på; `-ad-okontrollerat-cert` om domänkontrollantens certifikat inte är betrott på datorn.
- `-entra`: Entra ID och M365 via Microsoft Graph. Programmet visar en kod som skrivs in på microsoft.com/devicelogin; logga in med ett konto som får läsa katalogen (rollen Global läsare räcker). `-entra-tenant foretaget.onmicrosoft.com` om kontot finns i flera tenanter.
- `-dhcp-server namn`: kör `Export-DhcpServer` mot servern (bara på Windows, kräver DHCP-verktygen i RSAT). Annars kör man `Export-DhcpServer -File dhcp.xml` på DHCP-servern och anger `-dhcp-xml dhcp.xml`.
- `-dns-axfr zon@server`: zonöverföring från en DNS-server utanför AD, till exempel BIND. Kan anges flera gånger.
- `-krypterat`: krypterar paketet (AES-256-GCM med nyckel från scrypt). Lösenfrasen frågas efter, eller läses från `EC_EXPORT_LOSENFRAS` vid schemalagd körning. Lösenordet till AD kan på samma sätt anges i `EC_AD_LOSENORD`.

## Paketet

En zip-fil (eller `.ecx` om den är krypterad) med:

- `manifest.json`: version, källor, förslag till dirigentens frågor och varningar
- `anvandare.csv`: aktiva personer i det format som GUI:ts sida Användare läser in, med grupper
- `anvandare.json`, `grupper.json`, `datorer.json`, `dns.json`, `dhcp.json`, `m365-domaner.json`, `m365-licenser.json`: allt som exporterats
- `rapport.txt`: sammanfattning och checklista att skriva ut

Inbyggda konton (krbtgt, Administrator, tjänstekonton med SPN, gäster) och inbyggda grupper (Domain Users, Account Operators ...) finns med i JSON-filerna men markeras `system` och tas inte med i CSV-filen. AD:s egna DNS-poster (`_msdcs`, `_ldap._tcp`, domänkontrollanternas adresser) markeras `ad`.

## Rutin

Kör exporten en gång i månaden och när många har börjat eller slutat, till exempel som schemalagd aktivitet. Förvara paketet och lösenfrasen åtskilda och offline, gärna tillsammans med USB-minnet. Paketet innehåller personuppgifter om alla anställda.

## Läsa in paketet i dirigenten

På GUI:ts sida **Exportpaket** väljer teknikern filen och skriver lösenfrasen om paketet är krypterat. Gör det innan planens första frågor besvaras:

- Företagets namn och domän fylls i som förslag. Det nya nätet föreslås så att det inte krockar med det gamla.
- På sidan **Användare** finns knappen *Hämta användare från exportpaketet*, som visar samma förhandsgranskning som en CSV-fil. Alla får nya lösenord.
- DNS-steget lägger in företagets externa poster (MX, SPF, CNAME till molntjänster, publika adresser). Interna namn som pekade på det gamla nätet visas på sidan Exportpaket och måste återskapas för hand.
- Sidan visar också DHCP-reservationer (ofta skrivare), datorer per operativsystem, gamla servrar och checklistan över det som samlas in för hand.
