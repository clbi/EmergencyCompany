# 4. Loggning och övervakning via socd

Status: beslutad

## Sammanhang

Efter en ransomware-attack måste man kunna se om angriparen försöker komma tillbaka. Claes har ett separat projekt, socd, för loggning och övervakning.

## Beslut

Alla komponenter (dirigent, värdagent och tjänster) loggar strukturerat från start och skickar loggarna till socd. socd deployas som en tjänst i fas 3. Innan dess buffras loggarna på värden.

## Konsekvenser

socd ([clbi/ProxmoxSoc](https://github.com/clbi/ProxmoxSoc)) tar emot syslog över TLS med klientcertifikat. Exporten i `internal/logging` skickar därför RFC 5424-meddelanden med octet counting till port 6514, buffrar på disk tills socd svarar och håller anslutningen öppen. Hur socd driftsätts och kopplas in beskrivs i ADR 0009.

## Ersatt antagande

Innan socd:s gränssnitt var känt antog vi OTLP/HTTP (`POST /v1/logs`). Det byttes mot syslog över TLS i december 2026.
