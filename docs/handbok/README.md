# Handbok för teknikern på plats

Den här handboken är för dig som kommer till ett företag som drabbats av ransomware, med EmergencyCompanys USB-minne i fickan. Den beskriver vad du behöver ha med dig, hur du installerar dirigenten och värden, vad varje fråga i GUI:t betyder och hur du kontrollerar att allt fungerar.

Begreppen (dirigent, värd, plan, steg, fråga, katalog …) förklaras i [CONTEXT.md](../../CONTEXT.md). Besluten bakom står i [docs/adr/](../adr/).

## Översikt

[![Så går installationen till, från förberedelser till överlämning](installationsflode.svg)](installationsflode.svg)

Adresserna i nätet står i [nätverkskartan](natverkskarta.svg), och hur datorerna installeras och ansluts i [klientflödet](klientflode.svg).

## Kapitel

1. [Förberedelser](01-forberedelser.md): hårdvara, USB-minnet och exportpaketet som tas ut i förväg
2. [Installera dirigent och värd](02-installation.md): installationsprogrammet på maskinernas skärm
3. [Planen i GUI:t](03-planen.md): varje fråga, i den ordning den kommer
4. [Användare, inloggning och valv](04-anvandare.md): katalogen, passkeys och var lösenorden finns
5. [Windows och Microsoft 365](05-windows-och-m365.md): tillvalen och vad de kräver
6. [Kontrollera resultatet](06-kontroll.md): checklista innan du lämnar över
7. [Larm i socd](07-larm.md): vad larmen betyder och vad du gör
8. [Felsökning](08-felsokning.md)
9. [Miljön som kod](09-miljon-som-kod.md): foretaget.yaml, git-servern, pull requests och avvikelser

## Kortversionen

1. Ha med USB-minnet, två maskiner (dirigent och en värd med **två nätverkskort**), en egen switch och helst exportpaketet med lösenfras.
2. Koppla bort det gamla nätet. Det nya nätet byggs på en egen switch.
3. Bestäm IP-nätet innan du installerar, till exempel `10.20.0.0/24`. Värden får `.2`, dirigenten `.3`, routern blir `.1`.
4. Boota värden från USB-minnet, välj **Värd**, statisk adress `10.20.0.2/24`, välj LAN-kortet. Starta om utan USB-minnet.
5. Boota dirigenten, välj **Dirigent**, statisk adress `10.20.0.3/24`, gateway och DNS `10.20.0.1`. Starta om utan USB-minnet.
6. GUI:t visas på dirigentens skärm. Läs in exportpaketet på sidan **Exportpaket** först, och svara sedan på frågorna under **Plan**. Svara på `natverk.subnat` med samma nät som du installerade med.
7. Skriv in parningskoden från värdens skärm när dirigenten frågar efter den.
8. Lägg in användarna under **Användare** när katalogen är igång, och dig själv i gruppen `admins`.
9. Gå igenom [kontrollistan](06-kontroll.md) och lämna över valvet, socd och startlösenorden.

## Vad som inte finns än

- **Backup** (fas 5, [ADR 0014](../adr/0014-backup.md)) är planerad men inte byggd. Det finns ingen nattlig backup av den nya miljön ännu. Säg det till kunden.
- Skrivare ingår inte.
