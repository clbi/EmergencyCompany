VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# Releasenyckelns publika del (ADR 0019). Sätts av release.yml; utan den
# söker installationsprogrammet inte efter nyare versioner.
RELEASE_PUBKEY ?=
LDFLAGS := -s -w -X github.com/clbi/emergencycompany/internal/version.Version=$(VERSION) \
	-X github.com/clbi/emergencycompany/internal/release.PublicKey=$(RELEASE_PUBKEY)
BIN := bin
# Använd den installerade Go-versionen; beroendena är valda för go.mod:s version.
export GOTOOLCHAIN := local

# socd (Claes loggsystem, github.com/clbi/proxmoxsoc) byggs från en låst
# version. Det kräver en nyare Go än resten, som hämtas vid behov.
SOCD_VERSION ?= 934bd41172ef92e90c41f07353e53087b02bbe35
SOCD_GO ?= go1.26.0

# restic tar backup av värdarnas arbetslaster (ADR 0014). Den läggs i
# tjänsternas rotkatalog och i /usr/local/bin.
RESTIC_VERSION ?= v0.18.1

# CCCP (ADR 0017): CCCP-servern byggs från en låst version med den Go den
# kräver, och granskningsverktyget (skript) hämtas som zip från samma låsta
# version av klientrepot.
CCCP_SERVER_VERSION ?= 596c97aae2cfcfc50ae052638df3f4939ecb5a73
CCCP_SERVER_GO ?= go1.27.0
CCCP_TOOL_VERSION ?= a2c0715942491c469a5e4e5a875ddc005941e797

.PHONY: all build export usb windows klienter chattprogram socd restic cccp test lint fmt clean image image-test avbilder

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

# ec-usb skapar USB-minnet på teknikerns dator (scripts/usb.sh, scripts/usb.ps1).
# Det publiceras i varje release.
usb:
	for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		GOOS=$${p%/*} GOARCH=$${p#*/} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(BIN)/ec-usb-$${p%/*}-$${p#*/}$$( [ $${p%/*} = windows ] && echo .exe ) ./cmd/ec-usb || exit 1; \
	done

# ec-export körs hos företaget i förväg, oftast på en Windows-dator i domänen.
export:
	for p in windows/amd64 linux/amd64 darwin/arm64; do \
		GOOS=$${p%/*} GOARCH=$${p#*/} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(BIN)/ec-export-$${p%/*}-$${p#*/}$$( [ $${p%/*} = windows ] && echo .exe ) ./cmd/ec-export; \
	done

# Klientagenten och socd-agent för företagets Windows-datorer (ADR 0008).
# De läggs i tjänsternas rotkatalog under /windows, där klienthanteringen
# delar ut dem. go install lägger korskompilerade program i GOPATH/bin/windows_amd64.
WINDOWS_GOBIN = $(shell GOTOOLCHAIN=$(SOCD_GO) go env GOPATH)/bin/windows_amd64
# wimboot startar Windows PE vid nätverksinstallation (windeploy).
WIMBOOT_VERSION ?= v2.8.0
WIMBOOT_SHA256 ?= 74d4bf3d09386ccbbe907d9db59030f8cd8c88f7b4ccb799d386f31def11b3fe

# WireGuard för Windows ger Windows-datorerna deras VPN-tunnel (ADR 0018).
# Klienthanteringen delar ut den som paket.
WIREGUARD_VERSION ?= 1.1.1
WIREGUARD_SHA256 ?= 7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242

# Chattprogrammet (Mattermost Desktop) för alla datorer. Klienthanteringen
# delar ut det och agenten installerar om det när versionen byts. Version och
# kontrollsummor ändras tillsammans; se docs/adr/0020-chattprogrammet.md.
MATTERMOST_DESKTOP_VERSION ?= 6.4.3
MATTERMOST_DESKTOP_URL = https://github.com/mattermost/desktop/releases/download/v$(MATTERMOST_DESKTOP_VERSION)
# <fil uppströms> <namn på USB-minnet> <katalog> <sha256>
MATTERMOST_DESKTOP_FILES = \
	mattermost-desktop-$(MATTERMOST_DESKTOP_VERSION)-win-x64.msi mattermost-windows-amd64.msi windows 58071accbfcd0a504f269b34e9adfc05243122570b4d9b44b03308010a53af1a \
	mattermost-desktop-$(MATTERMOST_DESKTOP_VERSION)-mac-universal.dmg mattermost-darwin-universal.dmg klienter 4d6d7d8651072c70277b9efd7424fd03805cd003094893edef04dbe7d3193598 \
	mattermost-desktop_$(MATTERMOST_DESKTOP_VERSION)-1_amd64.deb mattermost-linux-amd64.deb klienter 99d29665837a879df8de26017dabf5e0c35e9087bf559fb6a234272945614bc5 \
	mattermost-desktop_$(MATTERMOST_DESKTOP_VERSION)-1_arm64.deb mattermost-linux-arm64.deb klienter 50f395dab25542b11f7ddbe95d475dc859bf725ba071de068cacf3bd4323a099 \
	mattermost-desktop-$(MATTERMOST_DESKTOP_VERSION)-linux-x86_64.rpm mattermost-linux-amd64.rpm klienter 79580c064de7d1588612a66636e10cd0374d10fd9a8dc102bb0f55ffca6e3e22 \
	mattermost-desktop-$(MATTERMOST_DESKTOP_VERSION)-linux-aarch64.rpm mattermost-linux-arm64.rpm klienter 696b7aa8df2990ebd4bebf9cce604768f34642a7cb9d89645bedb6fa9270051a

chattprogram:
	set -- $(MATTERMOST_DESKTOP_FILES); \
	while [ $$# -gt 0 ]; do \
		mkdir -p $(BIN)/$$3; \
		if ! echo "$$4  $(BIN)/$$3/$$2" | sha256sum -c --status - 2>/dev/null; then \
			curl -sSfL -o $(BIN)/$$3/$$2 $(MATTERMOST_DESKTOP_URL)/$$1 || exit 1; \
			echo "$$4  $(BIN)/$$3/$$2" | sha256sum -c - || { rm -f $(BIN)/$$3/$$2; exit 1; }; \
		fi; \
		shift 4; \
	done

windows:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/windows/ec-klient.exe ./cmd/ec-klient
	GOTOOLCHAIN=$(SOCD_GO) GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w" github.com/clbi/proxmoxsoc/cmd/socd-agent@$(SOCD_VERSION)
	install -D -m 0644 $(WINDOWS_GOBIN)/socd-agent.exe $(BIN)/windows/socd-agent.exe
	curl -sSfL -o $(BIN)/windows/wimboot https://github.com/ipxe/wimboot/releases/download/$(WIMBOOT_VERSION)/wimboot
	echo "$(WIMBOOT_SHA256)  $(BIN)/windows/wimboot" | sha256sum -c -
	curl -sSfL -o $(BIN)/windows/wireguard-amd64.msi https://download.wireguard.com/windows-client/wireguard-amd64-$(WIREGUARD_VERSION).msi
	echo "$(WIREGUARD_SHA256)  $(BIN)/windows/wireguard-amd64.msi" | sha256sum -c -

# Klientagenten och socd-agent för Mac och Linux (ADR 0015), som
# klienthanteringen delar ut från /klienter i tjänsternas rotkatalog.
# socd-agent byggs i modulens katalog, eftersom go install inte kan lägga
# korskompilerade program i GOBIN.
UNIX_PLATFORMS = linux-amd64 linux-arm64 darwin-amd64 darwin-arm64

klienter:
	for p in $(UNIX_PLATFORMS); do \
		GOOS=$${p%-*} GOARCH=$${p#*-} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/klienter/ec-klient-$$p ./cmd/ec-klient || exit 1; \
	done
	dir=$$(cd /tmp && GOTOOLCHAIN=$(SOCD_GO) GOFLAGS=-mod=mod go mod download -json github.com/clbi/proxmoxsoc@$(SOCD_VERSION) | sed -n 's/^\t"Dir": "\(.*\)",$$/\1/p'); \
	test -n "$$dir" || exit 1; \
	for p in $(UNIX_PLATFORMS); do \
		(cd "$$dir" && GOTOOLCHAIN=$(SOCD_GO) GOOS=$${p%-*} GOARCH=$${p#*-} CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
			-o $(abspath $(BIN))/klienter/socd-agent-$$p ./cmd/socd-agent) || exit 1; \
	done

socd:
	GOTOOLCHAIN=$(SOCD_GO) GOBIN=$(abspath $(BIN)) CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w" github.com/clbi/proxmoxsoc/cmd/socd@$(SOCD_VERSION)

cccp:
	GOTOOLCHAIN=$(CCCP_SERVER_GO) GOBIN=$(abspath $(BIN)) CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w -X main.version=$(CCCP_SERVER_VERSION)" github.com/clbi/CCCP-Server/cmd/cccp-server@$(CCCP_SERVER_VERSION)
	rm -rf $(BIN)/cccp && mkdir -p $(BIN)/cccp && git init -q $(BIN)/cccp/src
	git -C $(BIN)/cccp/src fetch -q --depth 1 https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP $(CCCP_TOOL_VERSION)
	git -C $(BIN)/cccp/src archive --format=zip --prefix=wincompliance/ -o ../wincompliance-tool.zip FETCH_HEAD -- . ':!tests'
	rm -rf $(BIN)/cccp/src

restic:
	GOBIN=$(abspath $(BIN)) CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w" github.com/restic/restic/cmd/restic@$(RESTIC_VERSION)

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run ./...

fmt:
	gofmt -w .

clean:
	rm -rf $(BIN)

# Bygger den bootbara USB-imagen (kräver root och mkosi). Se image/README.md.
image: build socd restic cccp windows klienter chattprogram avbilder
	cd image/initrd && mkosi --force build
	cd image && mkosi --force build

# Hämtar containeravbilderna som följer med på USB-minnet (kräver skopeo och zstd).
avbilder:
	scripts/hamta-avbilder.sh image/avbilder.txt out/avbilder

# Startar imagen i QEMU och installerar den på en tom disk.
image-test:
	python3 image/test.py

# Hela återställningen: dirigent och värd i QEMU, hela planen och kontroller
# från en klient (kräver root och KVM). Se image/e2e/e2e.py.
image-e2e:
	python3 image/e2e/e2e.py
