# EmergencyCompany

**Hela företagets IT tillbaka på en dag, från ett USB-minne.**

## Management summary

När ransomware slår till står företaget still. Servrar är krypterade, inloggningen fungerar inte, backuperna är ofta raderade och ingen vet vilka maskiner som går att lita på. Att återställa den gamla miljön tar veckor, och risken är stor att angriparen följer med tillbaka.

EmergencyCompany vänder på det. I stället för att laga det gamla bygger vi ett **nytt, rent och härdat företagsnät från ett blankt papper**, på plats och samma dag:

- **En tekniker, ett USB-minne, två datorer.** Teknikern bootar två maskiner från USB-minnet. Den ena blir dirigent med ett grafiskt gränssnitt, den andra blir värd och kör alla tjänster.
- **Gränssnittet ställer frågorna, resten sker av sig självt.** Företagsnamn, domän, IP-nät, om Microsoft 365 ska användas. Sedan bygger dirigenten nät, katalog, inloggning, chatt, filserver, backup och datorer, och visar progressen steg för steg.
- **Ingen ärver angriparens fotfäste.** Allt installeras nytt, med egna certifikat och härdning från första start. Användare och grupper kan föras över från den gamla miljön med ett exportpaket som tas ut i förväg.
- **Lösenord ersätts med passkeys.** En gemensam inloggning med passkeys till alla tjänster, även Microsoft 365, gör nätfiske och stulna lösenord verkningslösa.
- **Nästa attack blir inte en katastrof.** Backupen tas varje natt till ett lager som bara tar emot nya backuper och inte kan raderas, med valfri låst kopia i molnet. Allt loggar till en SOC som larmar, och hela företaget kan återställas från USB-minnet och backupdisken med 24 ord.
- **Inget att licensiera för grundmiljön.** Nät, katalog, inloggning, VPN, valv och övervakning är egna små tjänster i Go. Microsoft 365 och Windows är tillval.

Resultatet är ett företag som är igång igen med e-post, chatt, filer, Wi-Fi, VPN och fungerande datorer, i en miljö som är säkrare än den som föll.

## Så går det till

![Från USB-minne till fungerande företag i fem steg](docs/bilder/installation-i-korthet.svg)

Varje steg i planen har beroenden, så flera tjänster byggs samtidigt så fort det de behöver är klart. Den detaljerade bilden med varje fråga och varje steg finns i [installationsflödet](docs/handbok/installationsflode.svg), och hur det görs i praktiken står i [handboken för teknikern](docs/handbok/README.md).

## Nätverket som byggs

![Nätverkskarta: internet, värden med alla tjänster, switch, dirigent och datorer](docs/bilder/natverk-oversikt.svg)

Värden blir företagets router och brandvägg och kör alla tjänster som containrar och virtuella maskiner. Dirigenten styr värdarna över krypterade, ömsesidigt autentiserade anslutningar. Alla adresser och portar finns i den [detaljerade nätverkskartan](docs/handbok/natverkskarta.svg), och hur datorerna installeras och ansluts i [klientflödet](docs/handbok/klientflode.svg).

## Vad teknikern ser

<table>
<tr>
<td width="50%"><img src="docs/bilder/gui-plan.png" alt="Planen i GUI:t med alla steg klara"></td>
<td width="50%"><img src="docs/bilder/gui-backup.png" alt="Backupsidan som larmar om ovanligt många ändrade filer"></td>
</tr>
<tr>
<td>Planen visar varje steg och dess tillstånd, och ställer frågor när den behöver svar.</td>
<td>Backupsidan visar varje natts backup och larmar när en server plötsligt ändrar ovanligt många filer, som när något krypteras.</td>
</tr>
</table>

## Vad som ingår

| Område | Innehåll |
|---|---|
| Nät | Brandvägg och router, DNS, DHCP, NTP, Wi-Fi med RADIUS, WireGuard-VPN som alltid är uppe utanför kontoret |
| Identitet | Användarkatalog (LDAP), inloggning med passkeys och SSO, intern PKI, hemlighetsvalv, Samba AD för Windows |
| Samarbete | Mattermost-chatt, filserver med en share per grupp, Microsoft 365 som tillval |
| Datorer | Windows via nätverksinstallation eller som VM, Mac och Linux, egen klienthantering med uppdateringar |
| Säkerhet | Härdning enligt CCCP:s baseline, loggar och larm i socd, efterlevnadsgranskning av alla maskiner |
| Backup | Nattlig backup till ett lager som inte kan raderas, roterande backupdiskar, låst molnkopia, återställning av allt från USB-minnet |
| Drift | Signerade releaser, säkerhetsuppdateringar i ett underhållsfönster |

Begreppen förklaras i [CONTEXT.md](CONTEXT.md), planen står i [docs/plan.md](docs/plan.md) och besluten bakom i [docs/adr/](docs/adr/).

## Utveckling

Kräver Go 1.24 och golangci-lint.

```sh
make test    # tester med race-detektor
make lint    # go vet och golangci-lint
make build   # statiska binärer i bin/
```

Hela återställningen från USB-minnet testas varje natt i QEMU (se [image/e2e](image/e2e)).

### Struktur

- `cmd/dirigent`: webb-GUI och planmotor
- `cmd/vardagent`: agenten på varje värd
- `cmd/ec-svc`: de egna tjänsterna (DNS, DHCP, katalog, inloggning, valv med flera)
- `cmd/ec-install`: installationsprogrammet på USB-minnet
- `cmd/ec-klient`: agenten på Windows-, Mac- och Linux-datorerna
- `cmd/ec-export`: tar ut användare, grupper, DNS och DHCP ur företagets befintliga miljö i förväg (se [docs/export.md](docs/export.md))
- `cmd/ec-release`: signerade releaser
- `image/`: USB-imagen
- `internal/`: delade paket
- `docs/adr/`: arkitekturbeslut
