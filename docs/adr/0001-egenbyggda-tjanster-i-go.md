# 1. Egenbyggda tjänster som små Go-containrar

Status: beslutad

## Sammanhang

Företaget byggs upp från ett blankt papper och allt måste rymmas på ett USB-minne och fungera utan internet under uppbyggnaden. Färdiga produkter (Windows Server, Keycloak med flera) är stora, kräver licenser eller har många rörliga delar.

## Beslut

Kärntjänsterna byggs själva i Go som små, statiskt länkade containrar: DNS, DHCP, LDAP, NTP, brandvägg och router, PKI, identitetstjänst med passkeys, RADIUS, hemlighetsvalv, VPN och klienthantering. Hela projektet är en Go-monorepo.

Undantag där färdig programvara används: Mattermost (chatt), Samba AD (Windows-anslutning utan Entra ID), socd (eget separat projekt) och M365.

## Konsekvenser

Vi äger all kod och kan hålla imagen liten och offline-kapabel. Det kräver noggrann testning av protokoll (DNS, DHCP, LDAP, RADIUS, Kerberos-närliggande delar) som annars hade varit färdiga.
