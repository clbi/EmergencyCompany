# 18. Datorernas VPN är alltid uppe utanför kontoret

Status: beslutad (Claes bad om att alla klienter alltid ska köra med VPN; detaljerna är Claudes antaganden)

## Sammanhang

VPN:et från [ADR 0007](0007-fas3-tjanster-pa-routern.md) kräver att varje användare själv skapar en enhet på `https://vpn.<domän>` och importerar filen i WireGuard. Claes vill att alla klienter kopplar upp sig automatiskt så att de alltid kör med VPN. Företagets tjänster (inloggning, chatt, valv, filserver, klienthantering, socd) nås bara inifrån, så en dator utan VPN hemifrån är också en dator som inte får uppdateringar, policyer eller härdning och inte skickar loggar.

## Beslut

### En tunnel per dator, inte per användare

- Varje dator med klientagenten (Windows, Mac, Linux) får en egen WireGuard-tunnel. Den startar när datorn startar, före inloggningen, så den är uppe när användaren loggar in och oavsett vem som loggar in. På Windows betyder det att domäninloggningen når Samba AD även hemifrån.
- Agenten skapar tunnelns nyckel på datorn (`vpn.key` i agentens katalog). Den privata nyckeln lämnar aldrig datorn; den publika skickas vid incheckningen.
- Klienthanteringen lägger in nyckeln i VPN-tjänsten via ett nytt API (`PUT /v1/datorer/{id}` på `vpn.<domän>:7444`, ömsesidig TLS med dirigentens CA, samma klientcertifikat som klienthanteringen redan har mot PKI:n). Datorerna syns inte på någon användares VPN-sida och räknas inte mot gränsen per användare.
- Klienthanteringen minns varje dators inställning. Nås inte VPN-tjänsten svarar den med det som senast gällde, så att en dator utanför kontoret aldrig blir av med tunneln den checkar in genom.
- Agenten sparar inställningen (`vpn.json`), så att tunneln kommer upp efter en omstart hemma innan agenten kan checka in.
- En spärrad dator tas bort ur VPN:et.
- Användarnas egna enheter (telefoner, privata datorer) läggs fortfarande till på VPN-sidan.

### Uppe överallt utom på kontoret

- På kontorets nät, med kabel eller företagets Wi-Fi (som ligger på samma nät, med RADIUS), behövs ingen tunnel. Då tas den ner, så att trafiken på kontoret inte går ut och in genom routern.
- Kontoret känns igen på två saker: datorn har en adress i kontorets nät, och klienthanteringen svarar på sin LAN-adress (`<klient-IP>:443`) med ett certifikat från företagets CA för `klient.<domän>`. En adress i samma nät räcker alltså inte; ett hotell eller ett hemnät som råkar ha samma nät som kontoret ger tunnel.
- Agenten ser efter var datorn är var tionde sekund och frågar kontoret bara när datorns adresser ändras (och var tionde minut om den har en adress i kontorets nät men inte fick svar). Frågan görs med tunneln nere, så att den inte går genom tunneln.
- Tunneln är delad (split tunnel): bara tunnelns nät och kontorets LAN går genom den, och bara företagets domän slås upp hos företagets namnserver. Övrig trafik går direkt ut, som förut. Routerns brandvägg släpper inte VPN-trafik ut mot internet.

### Per plattform

- **Windows:** WireGuard för Windows (MSI, version i `Makefile`) följer med på USB-minnet och delas ut som paket av klienthanteringen till datorer som har VPN. Agenten skriver `ec-vpn.conf` i en katalog som bara SYSTEM och administratörer kan läsa och installerar en tunneltjänst (`wireguard.exe /installtunnelservice`), som startar med Windows och finns kvar om agenten stoppas. På kontoret tas tjänsten bort.
- **Mac och Linux:** wireguard-go körs i agenten (`utun` på Mac, `ec-vpn` på Linux), och adress och vägar sätts med `ifconfig`/`route` respektive `ip`. Namnuppslag för företagets domän: `/etc/resolver/<domän>` på Mac, `resolvectl` på Linux med systemd-resolved. Utan systemd-resolved sätts ingen namnserver, och namnen slås upp som förut.
- På Linux har tunnelns vägar metrik 50, så att de går före ett lokalt nät med samma adresser.

### Övrigt

- VPN-nätet blir /22 i nya installationer (drygt tusen datorer och enheter); /24 räckte inte när varje dator tar en adress.
- Sidan **Datorer** i dirigenten visar tunnelns läge per dator: uppe med adress, på kontoret, eller fel.

## Konsekvenser

- Klienthanteringens steg beror nu på VPN-steget.
- Hela vägen på Linux (tunnel upp utanför kontoret, TCP genom tunneln till routerns LAN, ner på kontoret) testas i nätverksnamnrymder. Windows och Mac är inte provade på riktig hårdvara.
- Användaren kan inte stänga av tunneln själv; det är meningen. Den som vill ha VPN av för en dator spärrar den eller ändrar klienthanteringens inställning.
- Inget heltäckande VPN (all trafik genom kontoret). Det skulle kräva NAT för VPN-nätet ut mot internet och att kontorets uppkoppling bär all trafik; det kan läggas till som tillval.
