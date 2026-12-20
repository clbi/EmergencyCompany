# 4. Loggning och övervakning via socd

Status: beslutad

## Sammanhang

Efter en ransomware-attack måste man kunna se om angriparen försöker komma tillbaka. Claes har ett separat projekt, socd, för loggning och övervakning.

## Beslut

Alla komponenter (dirigent, värdagent och tjänster) loggar strukturerat från start och skickar loggarna till socd. socd deployas som en tjänst i fas 3. Innan dess buffras loggarna på värden.

## Konsekvenser

Loggformat och överföring behöver stämmas av mot socd. Det är en öppen fråga tills socd:s gränssnitt är känt.
