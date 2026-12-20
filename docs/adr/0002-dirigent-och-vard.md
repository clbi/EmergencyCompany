# 2. Dirigent och värd från samma USB-image

Status: beslutad

## Sammanhang

Maskinen som bootas från USB-minnet ska guida teknikern och bygga upp miljön, men inte själv vara företagets server.

## Beslut

Samma image installeras i en av två roller, som väljs vid installation:

- **Dirigent**: kör webb-GUI:t och planmotorn. Kör inga företagstjänster.
- **Värd**: kör värdagenten, som startar tjänstecontainrar och VM:ar på uppdrag av dirigenten.

Dirigenten och värdagenten pratar HTTP med JSON över ömsesidig TLS (TLS 1.3). Dirigenten är certifikatutfärdare och utfärdar certifikaten när en värd paras ihop.

Vi valde HTTP/JSON framför gRPC för att slippa kodgenerering och extra beroenden; API:t är litet och strömning löses med server-sent events om det behövs. Containrar körs med Podman (Docker fungerar också, samma kommandorad) och VM:ar med libvirt.

## Konsekvenser

En image att bygga och testa. Dirigenten kan stängas av eller tas med när uppbyggnaden är klar utan att tjänsterna påverkas.
