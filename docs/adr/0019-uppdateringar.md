# 19. Signerade releaser, och USB-minnet installerar den senaste versionen

Status: beslutad. Claes: repot ska hållas uppdaterat hela tiden så att ingen installerar något gammalt, och programmet ska uppdatera sig självt om det har internet när man bootar på USB-minnet. Detaljerna nedan är antaganden gjorda av Claude.

## Sammanhang

Ett USB-minne kan ligga i en låda i månader innan det används. Imagen innehåller Ubuntu-paket, containeravbilder (Mattermost, Postgres, Samba) och egna program, och allt det blir gammalt. Samtidigt måste installationen fungera helt utan internet, och ett angripare som sitter i det drabbade nätet får inte kunna lura installationen att skriva något annat än vår image till disken.

## Beslut

**Releaser**

- Arbetsflödet *Release* (`.github/workflows/release.yml`) bygger imagen varje natt om `main` har ändrats sedan den senaste releasen, och annars en gång i veckan så att Ubuntus säkerhetsuppdateringar (mkosi tar med `noble-updates` och `noble-security`) och nya patchversioner av containeravbilderna kommer med. Det kan också köras manuellt.
- Versionen är datumet: `v2026.12.21`, och `v2026.12.21.2` om det blir flera samma dag. Den byggs in i programmen.
- En release innehåller imagen zstd-komprimerad och delad i bitar om 1000 MB (`emergencycompany.raw.zst.00`, `.01` …, under GitHubs gräns på 2 GiB per fil), programmen från samma bygge (`ec-program-linux-amd64.tar.zst`, hela `bin/`) och versionsfilen `manifest.json` med storlek och SHA-256 för varje fil och för den okomprimerade imagen.
- Versionsfilen signeras med en ed25519-nyckel (`manifest.json.sig`). Den privata delen finns bara i hemligheten `EC_RELEASE_KEY` i repot; den publika delen räknas fram ur den och byggs in i programmen (`internal/release.PublicKey`). En image som byggs lokalt utan nyckel söker inte efter nya versioner.
- De tio senaste releaserna sparas.

**Installationsprogrammet**

- När det startar söker det i upp till 30 sekunder efter den senaste releasen (`releases/latest/download/manifest.json`). Om versionsfilen är signerad med nyckeln, innehåller en image och är nyare än USB-minnet frågar det om den nya versionen ska installeras (förvalt ja).
- Den nya imagen hämtas och skrivs direkt till måldisken. Varje del kontrolleras när den är hämtad och hela imagen när den är skriven. Om hämtningen avbryts eller något inte stämmer installeras USB-minnets version i stället, så att installationen alltid blir klar. En felaktig signatur ger en varning och USB-minnets version.
- En äldre release än USB-minnets installeras aldrig, så en gammal signerad versionsfil kan inte användas för att nedgradera.

**Beroenden**

- Dependabot föreslår uppdateringar av Go-moduler, GitHub Actions och Samba-avbildens basavbild varje vecka. Patch- och minor-uppdateringar mergas automatiskt av *Merga Dependabot* när CI och övriga kontroller har gått igenom; större versioner föreslås inte.
- CI kontrollerar att `go.mod` står kvar på `go 1.24`, så en modul som kräver nyare Go stoppas.
- Komponenter som är låsta till en version i `Makefile` och `ci.yml` (socd, CCCP-servern och granskningen, restic, wimboot, golangci-lint, rest-server) och containeravbildernas X.Y-taggar i `image/avbilder.txt` kontrolleras varje vecka av *Låsta versioner* (`scripts/kolla-versioner.sh`). Om något har en nyare version öppnas eller uppdateras ärendet *Nya versioner av låsta komponenter*. De mergas inte automatiskt eftersom en ny version av till exempel socd eller CCCP kan behöva ändringar i koden.

## Konsekvenser

- Claes behöver skapa releasenyckeln en gång (se *Releasenyckeln* i `image/README.md`). Om den privata nyckeln försvinner kan en ny skapas, men USB-minnen med den gamla nyckeln hämtar då inte längre nya versioner, och de behöver skrivas om.
- Dirigenten sitter normalt bakom värden och har inte internet när den installeras. Om värden har hämtat en nyare version ska dirigenten också få den: koppla dirigenten till internet under installationen, eller skriv om USB-minnet. Handboken säger det.
- Installerade maskiner uppdateras inte av detta; det gör uppdateringen av den driftsatta miljön, som använder samma releaser och `internal/release`.
- USB-minnet själv skrivs inte om av installationsprogrammet, eftersom systemet körs från det.
