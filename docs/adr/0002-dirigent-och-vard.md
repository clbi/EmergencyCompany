# 2. Dirigent och värd från samma USB-image

Status: beslutad

## Sammanhang

Maskinen som bootas från USB-minnet ska guida teknikern och bygga upp miljön, men inte själv vara företagets server.

## Beslut

Samma image installeras i en av två roller, som väljs vid installation:

- **Dirigent**: kör webb-GUI:t och planmotorn. Kör inga företagstjänster.
- **Värd**: kör värdagenten, som startar tjänstecontainrar och VM:ar på uppdrag av dirigenten.

Dirigenten och värdagenten pratar gRPC över ömsesidig TLS. Certifikaten utfärdas av dirigenten när en värd paras ihop.

## Konsekvenser

En image att bygga och testa. Dirigenten kan stängas av eller tas med när uppbyggnaden är klar utan att tjänsterna påverkas.
