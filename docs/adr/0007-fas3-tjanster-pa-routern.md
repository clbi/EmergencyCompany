# 7. Fas 3:s tjänster får egna adresser på routern

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats)

## Sammanhang

Fas 3 lägger till företagets PKI, inloggningstjänsten med passkeys, hemlighetsvalvet, Wi-Fi-inloggning (RADIUS), VPN och chatt. Flera av dem är webbtjänster som vill ha port 443, och de körs alla på routervärden från ADR 0006.

## Beslut

- Varje webbtjänst får en egen adress på LAN-bryggan: id .10, chatt .11, valv .12, vpn .13 och pki .14. Brandväggstjänsten sätter adresserna (som routeradressen .1) och DNS pekar namnen dit. RADIUS och WireGuard ligger på routeradressen.
- Företagets CA skapas av PKI-tjänsten. Dirigenten hämtar `/ca.crt` första gången (lita vid första användning), kontrollerar att tjänstens certifikat är utfärdat av den och att CA:n är begränsad till företagets domän, och sparar den. Därefter signeras alla interna certifikat via `/v1/sign` med dirigentens klientcertifikat.
- Dirigenten skapar alla hemligheter, sparar dem i `hemligheter.json` (0600) och lägger en kopia i valvet under `tjanster/`. RADIUS-hemligheten för accesspunkterna läggs under `delat/` så att personalen ser den.
- Mattermost loggar in via inloggningstjänstens GitLab-gränssnitt (Team Edition stöder inte OIDC). Användare utan e-post i katalogen får `användarnamn@domän`.
- Dirigentens eget GUI fortsätter på HTTP med inloggningskoden från skärmen; inloggning via inloggningstjänsten läggs till som alternativ när den är uppe. Företagets CA kan laddas ner utan inloggning på `/foretags-ca.crt`.

## Konsekvenser

- Nätet behöver .10–.14 lediga, vilket gäller eftersom DHCP delar ut .100–.249.
- Demon `scripts/demo-fas3.py` kör hela planen i nätverksnamnrymder och visar passkey-inloggning i chatten, Wi-Fi med EAP-TTLS och VPN från internet.
