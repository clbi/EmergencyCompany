# 9. socd tar emot loggarna från alla servrar

Status: beslutad. Claes: socd är [clbi/ProxmoxSoc](https://github.com/clbi/ProxmoxSoc), och alla servrar och klienter ska logga dit. Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

socd tar emot syslog över TLS med klientcertifikat (port 6514), sparar i SQLite, kör regler och har ett webbgränssnitt med passkeys. Det är ett eget Go-program, och det kräver en nyare Go än resten av repot.

## Beslut

- socd byggs från en låst version med `make socd` (Go 1.26 hämtas vid behov) och ligger som `/socd` i tjänsternas rotkatalog. `ec-svc socd` startar den med konfigurationen från dirigenten, så den körs som de andra inbyggda tjänsterna (ADR 0005).
- socd får en egen adress, `soc.<domän>`. Det är nästa i raden efter tjänsterna i ADR 0007 (.15). Där tar den emot syslog över TLS på 6514, okrypterad syslog på UDP 514 för accesspunkter och switchar, och har webbgränssnittet på 443.
- socd:s servercertifikat kommer från företagets PKI, och socd godtar bara klientcertifikat från företagets CA. Dirigenten får ett klientcertifikat med namnet `dirigent`, och varje värd ett med sitt eget namn.
- Dirigenten skickar sina egna loggar och ställer in varje parad värd (`PUT /v1/logging` i värdagentens API).
- Värdagenten skickar sina egna loggar. Den läser också loggarna från alla `ec-`-containrar (`podman logs`, även Mattermost och Postgres) och från systemjournalen, och skickar dem vidare. Tjänsterna i `ec-svc` skriver bara till stderr.
- Webbgränssnittets lösenord skapas av dirigenten och läggs i valvet under `delat/socd`. Efter första inloggningen lägger man till en passkey i socd.
- Loggarna buffras på disk tills socd svarar, så inget från uppbyggnaden går förlorat.

## Konsekvenser

- En värd som paras ihop efter socd-steget behöver ett eget klientcertifikat och `SetLogging`. Det gör socd-steget för alla värdar som finns. Fas 4 ska anropa samma sak när den lägger till värdar.
- Klienter (Windows, Mac och Linux) ska logga med socd-agent. Det kopplas in när fas 4 deployar klienter.
- Grundreglerna för EmergencyCompany ligger i `internal/services/socd/rules/`. De byggs in i `ec-svc` och skrivs till `/data/rules/emergencycompany/` vid varje start. Egna regler läggs bredvid i `/data/rules/` och lämnas orörda. Reglerna larmar på misslyckade inloggningar (inloggningstjänsten, LDAP, dirigenten, socd, SSH, Wi-Fi), lösenordsspray, kopierade passkeys, nya administratörer, nekad åtkomst i valvet, nya VPN-enheter, DHCP utan adresser och tjänster som inte startar. `TestRulesWithRealSocd` provar dem mot en riktig socd.
- Ändrade gruppmedlemskap i katalogen loggas (`lagd till i grupp`, `borttagen ur grupp`), så att regeln för nya administratörer har något att gå på.
- Demon `scripts/demo-fas3.py` visar att dirigenten, värdagenten och alla containrar hamnar i socd.
