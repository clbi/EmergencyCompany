# 20. Chattprogrammet på alla datorer

Status: beslutad (Claes frågade om Mattermost-klienten deployas på alla klienter; detaljerna är Claudes antaganden)

## Sammanhang

Mattermost-servern sätts upp i fas 3 på `https://chatt.<domän>` med inloggning via identitetstjänsten och passkey ([ADR 0007](0007-fas3-tjanster-pa-routern.md)). Datorerna fick däremot inget chattprogram: användarna fick själva hitta webbadressen eller ladda ner Mattermost Desktop och skriva in servern. Efter ett ransomwareangrepp kan internet vara avstängt eller opålitligt, och chatten är ofta det första alla behöver.

## Beslut

- **Mattermost Desktop följer med på USB-minnet**, låst till en version och kontrollsummor i `Makefile` (`MATTERMOST_DESKTOP_VERSION`, `make chattprogram`). Filerna hämtas från projektets GitHub-releaser när imagen byggs och läggs i tjänsternas rotkatalog: MSI:n under `/windows`, Mac- och Linux-filerna under `/klienter`. Inget hämtas från internet hos företaget.
- **Klienthanteringen delar ut programmet till alla datorer** med agenten, på samma sätt som WireGuard i [ADR 0018](0018-vpn-alltid-uppe.md):
  - Windows (x64): `mattermost-windows-amd64.msi`, installeras för alla användare i `C:\Program Files\Mattermost`.
  - Mac (Apple Silicon och Intel): den universella `.dmg`:n. Agenten monterar den och kopierar `Mattermost.app` till `/Applications`.
  - Linux (amd64 och arm64): `.deb` med apt eller `.rpm` med dnf. Agenten berättar vilket datorn kan installera.
- **Programmet är förinställt på företagets chatt.** Servern heter som företaget. Inloggningen sker på servern, med passkey via identitetstjänsten, precis som i webbläsaren.
  - Windows: registervärden under `HKLM\SOFTWARE\Policies\Mattermost` (Mattermosts egna GPO-nycklar): `DefaultServerList` och `EnableAutoUpdater=0`.
  - Mac: hanterade inställningar i `/Library/Managed Preferences/Mattermost.Desktop.plist` med samma nycklar, som programmet läser med CFPreferences.
  - Linux har inga policyer. Inloggningshjälpen (`ec-klient anvandare`) lägger till servern i användarens `~/.config/Mattermost/config.json` och behåller användarens egna servrar och inställningar.
  - Användarna kan fortfarande lägga till egna servrar.
- **Programmet hålls uppdaterat av klienthanteringen, inte av sig självt.** Programmets egen uppdatering är avstängd, eftersom den kräver internet och skulle installera versioner som ingen kontrollerat. Paketet har `upgrade` satt: agenten minns kontrollsumman för filen den senast installerade (`paket.json` i agentens katalog) och installerar om när klienthanteringen delar ut en ny fil. En ny version når datorerna när USB-minnet eller den driftsatta miljön uppdateras (ADR 0019), och versionen höjs i `Makefile` tillsammans med kontrollsummorna.
- Paket som fanns redan när agenten först såg dem antas vara den versionen och installeras inte om förrän nästa version.
- Äldre agenter på Mac får inte `.dmg`:n, eftersom de skulle försöka köra den som ett program. Agenten berättar att den klarar det (`packageUpgrade`).

## Konsekvenser

- USB-minnet växer med ungefär 760 MB (sex installationsfiler).
- Windows på ARM får inget chattprogram; klientagenten finns bara för x64.
- Passkeys i programmet går genom Electron (Chromium). På Windows används Windows Hello och säkerhetsnycklar som i Edge. På Mac och Linux fungerar säkerhetsnycklar, men passkeys i iCloud-nyckelringen eller Touch ID är inte provade i programmet. Fungerar de inte loggar användaren in i webbläsaren på `https://chatt.<domän>` i stället.
- Inte provat på riktig hårdvara: installationen på Mac (`hdiutil`/`ditto`) och att programmet läser de hanterade inställningarna. Logiken är testad med låtsade kommandon.
