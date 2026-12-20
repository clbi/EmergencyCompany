# 6. Första värden är router mellan företagets nät och internet

Status: beslutad

## Sammanhang

I fas 2 behöver det nya nätet en router med brandvägg, DNS, DHCP, NTP och en katalog. Det smittade nätet ska inte användas. Vi vill klara oss med så få maskiner som möjligt, och dirigenten måste kunna nå värden innan det nya nätet har DHCP.

## Beslut

- Den första parade värden blir router. Den behöver två nätverkskort: ett mot företagets nya nät (LAN) och ett mot internet (WAN).
- Värden installeras med sin statiska adress (till exempel 10.20.0.2/24) på LAN-kortet, som bryggas till `br0`. Dirigenten sitter på samma nät och parar ihop värden där. Övriga kort får adress via DHCP, så WAN-kortet får sin adress från internetleverantören. Installationsprogrammet frågar vilket kort som är LAN när det finns flera.
- Värdagenten annonserar sig på varje korts egen broadcastadress, eftersom 255.255.255.255 bara går ut på kortet med standardvägen (WAN).
- Planen frågar vilket kort som är LAN och WAN (med förslag utifrån var dirigenten når värden och var standardvägen går), och startar sedan brandvägg, DNS, NTP, LDAP och DHCP på värden med värdens nätverk.
- Routern får nätets första adress (10.20.0.1) som extra adress på LAN-kortet. Brandväggstjänsten sätter den och kontrollerar den regelbundet, eftersom systemd-networkd kan ta bort adresser den inte själv satt. DNS, NTP och DHCP lyssnar på den adressen, så de krockar inte med systemd-resolved på 127.0.0.53.
- Brandväggen styr bara gränsen mot WAN. Trafik mellan LAN, containrar och VM:ar lämnas orörd.
- DNS-frågor om internet skickas vidare till värdens egna DNS-servrar (från internetleverantören), annars till Quad9 och Cloudflare.

## Konsekvenser

- En värd med bara ett nätverkskort kan inte bli router; planen säger det tydligt. Ett USB-nätverkskort räcker.
- WAN med statisk adress stöds inte än.
- Katalogens admin-API nås på värdens LAN-adress (port 7389) med dirigentens klientcertifikat.
- Demon `scripts/demo-fas2.py` visar hela kedjan i nätverksnamnrymder: klienten får adress via DHCP, slår upp namn, når internet och loggar in mot LDAP, medan trafik från internet stoppas.
