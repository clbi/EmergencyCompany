# 15. Mac- och Linux-klienter

Status: beslutad (antaganden gjorda av Claude, Claes har inte tillfrågats om detaljerna)

## Sammanhang

Företagen har ofta några Mac- och Linux-datorer bredvid Windows. De ska kunna anslutas till den nya miljön lika enkelt som Windows-datorerna i [ADR 0008](0008-windows-klienter.md): lita på företagets CA, komma på Wi-Fi med RADIUS, nå filservern, logga in i tjänsterna med passkey, hållas uppdaterade och skicka sina loggar till socd ([ADR 0009](0009-socd-tar-emot-alla-loggar.md)). Mac och Linux installeras inte om från USB-minnet; de finns redan, eller installeras av användaren.

## Beslut

### Samma klienthantering och agent

- Klienthanteringen (`klient.<domän>`) och klientagenten `ec-klient` används även för Mac och Linux. Agenten byggs för `linux-amd64`, `linux-arm64`, `darwin-amd64` och `darwin-arm64` (`make klienter`) och ligger under `/klienter` i tjänsternas rotkatalog, bredvid socd-agent för samma plattformar.
- Agenten rapporterar plattform och processor vid incheckningen. Svaret skiljer sig per plattform: Windows får registervärden som förut, Mac och Linux får företagets CA, uppdateringsinställningar, Wi-Fi, utdelningar, bokmärken, paket för sin plattform (`.pkg` på Mac, `.deb` eller `.rpm` på Linux, med en fil som visar att paketet finns) och socd-agent för sin plattform.
- På Linux körs agenten som systemd-tjänst, på Mac som launchd-tjänst (`se.emergencycompany.ec-klient`). Programmet ligger i `/usr/local/bin/ec-klient`, tillståndet i `/var/lib/ec-klient` respektive `/var/db/ec-klient`.

### Anslutning med ett kommando

- Klienthanteringen delar ut `install.sh` över HTTP utan inloggning, som `setup.ps1`. Skriptet innehåller företagets CA, installationstoken och agentens SHA-256 för varje plattform. Det installerar CA:n i systemet, hämtar agenten över HTTPS med CA:n, kontrollerar kontrollsumman och kör `ec-klient install`.
- Dirigentens steg **Mac och Linux: anslutning** visar kommandot, som kontrollerar skriptets SHA-256 innan det körs:
  `curl -fsSo ec.sh http://klient.<domän>/install.sh && echo "<sha256>  ec.sh" | shasum -a 256 -c && sudo sh ec.sh`
- Steget frågar efter Wi-Fi-nätets namn (SSID) och berättar för klienthanteringen om Wi-Fi, utdelningarna och tjänsterna (`PUT /v1/miljo` i dirigentens API).

### Företagets CA och passkey-inloggning

- Linux: CA:n läggs i `update-ca-certificates` (Debian, Ubuntu) eller `update-ca-trust` (Fedora, RHEL). Firefox får en policy (`/etc/firefox/policies/policies.json`) som installerar CA:n och litar på systemets CA:er. Chrome och Chromium på Linux läser användarens NSS-databas, så inloggningshjälpen (nedan) lägger in CA:n där med `certutil` om det finns.
- Mac: macOS kräver att en människa godkänner nya rotcertifikat. `install.sh` körs med sudo i Terminal och lägger in CA:n med `security add-trusted-cert`, och profilen `foretaget.mobileconfig` innehåller den också. Agenten kontrollerar bara att macOS litar på CA:n och rapporterar annars ett fel som säger att profilen ska godkännas.
- Inloggning med passkey sker i webbläsaren mot identitetstjänsten, som för alla andra tjänster. På Mac används iCloud-nyckelringen eller en telefon; på Linux en telefon (via QR-kod) eller en säkerhetsnyckel, eftersom Linux saknar inbyggd passkey-lagring. Själva inloggningen på datorn sker fortfarande med datorns lokala konto.
- Webbläsarna på Linux får bokmärken till inloggningen, chatten, valvet och VPN-sidan i mappen **Företaget**.

### Wi-Fi

- Wi-Fi använder samma EAP-TTLS med PAP som i [ADR 0007](0007-fas3-tjanster-pa-routern.md). Datorn litar bara på servernamnet `radius.<domän>` från företagets CA.
- Linux: agenten lägger in nätet i NetworkManager (`/etc/NetworkManager/system-connections/`). Lösenordet ägs av användaren, så NetworkManager frågar efter namn och lösenord ur katalogen första gången.
- Mac: Wi-Fi kan inte ställas in tyst utan MDM. Klienthanteringen delar ut profilen `foretaget.mobileconfig` (CA och Wi-Fi, osignerad), som `install.sh` öppnar och användaren godkänner i Systeminställningar.

### Filservern och VPN

- Utdelningarna (`gemensam` och `hem` på `filer.<domän>`) skrivs till `/etc/ec-klient/miljo.json`. Inloggningshjälpen `ec-klient anvandare` körs som användaren vid inloggning (autostart i `/etc/xdg/autostart` på Linux, en LaunchAgent på Mac). På Linux blir utdelningarna bokmärken i filhanteraren (GTK), på Mac genvägar i mappen `~/Filservern`. Inloggningen till filservern sparas i nyckelringen första gången.
- VPN är personligt och skapas av användaren på `vpn.<domän>` med passkey, som förut. Mac använder WireGuard-appen; Linux läser in filen med `nmcli connection import type wireguard`.

### Uppdateringar

- Linux med apt: `unattended-upgrades` installeras vid behov och slås på, och `apt-daily-upgrade.timer` körs vid timmen i policyn. Linux med dnf: `dnf-automatic` med `apply_updates = yes` och samma tid. Datorn startas inte om automatiskt.
- Mac: automatisk kontroll, nedladdning, säkerhetsuppdateringar och (enligt policyn) macOS- och App Store-uppdateringar slås på med `defaults`. macOS väljer själv tiden.
- Policyns uppskjutning av uppdateringar gäller bara Windows.

### Loggning

socd-agent installeras som på Windows: agenten ber klienthanteringen om ett klientcertifikat från företagets PKI med namnet `klient-<datornamn>`, hämtar socd-agent för sin plattform och kör `socd-agent install`. På Linux skickas systemd-journalen, på Mac de säkerhetsrelevanta delarna av unified log.

## Konsekvenser

- Installationstoken står i `install.sh`, som går att hämta från hela LAN:et, precis som i `setup.ps1`. Den som kan nå LAN:et kan alltså registrera en dator. Datorer spärras i klienthanteringen.
- Mac-profilen är inte signerad och visas som overifierad i Systeminställningar. Signering kräver ett certifikat som macOS redan litar på.
- Utan MDM kan inte Wi-Fi, CA eller tjänster på Mac ställas in utan att användaren godkänner det. Apples MDM (med push-certifikat från Apple) är ett möjligt senare steg.
- Linux-stödet förutsätter systemd, och för Wi-Fi NetworkManager. Saknas något rapporterar agenten det som ett fel i klienthanteringen i stället för att stanna.
- Inloggning på själva datorn med katalogens konton (SSSD på Linux, Platform SSO på Mac) ingår inte.
