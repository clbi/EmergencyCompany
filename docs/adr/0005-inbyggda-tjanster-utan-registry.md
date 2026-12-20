# 5. Inbyggda tjänster körs från USB-imagen utan registry

Status: beslutad

## Sammanhang

De egna tjänsterna (DNS, DHCP, NTP, LDAP, brandvägg med flera) ska kunna starta utan internet, direkt från det som finns på USB-minnet. Containerimages i ett registry kräver nätåtkomst eller ett lokalt registry.

## Beslut

Alla egna tjänster byggs in i en statisk Go-binär, `ec-svc`, med ett underkommando per tjänst. USB-imagen har en minimal rotkatalog, `/usr/lib/emergencycompany/rootfs`, med `ec-svc` och CA-certifikat. Värdagenten kör en tjänst med `podman run --read-only --rootfs <rotkatalog> /ec-svc <tjänst>`.

- Konfigurationen skickas av dirigenten i arbetslasten (`Workload.Files`), skrivs av värdagenten och monteras skrivskyddat på `/etc/ec`. Huvudfilen är `/etc/ec/config.json`.
- Beständig data (till exempel DHCP-leases och katalogen) ligger på `/data` om arbetslasten begär det (`Workload.Data`).
- Tjänsterna loggar till stderr; värdagenten läser containerloggarna och skickar dem till socd (ADR 0009).

Färdiga produkter som Mattermost och Samba AD körs som vanliga containerimages. De följer med på USB-minnet som arkiv (image/avbilder.txt) och läses in i Podman utan internet (#18).

## Konsekvenser

En binär att bygga, versionera och testa, och samma version på dirigent och värd. Inbyggda tjänster kräver Podman (Docker saknar `--rootfs`). Tjänsterna isoleras med containerns namnrymder men delar binär.
