VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The public part of the release key (ADR 0019). Set by release.yml; without it
# the installer does not look for newer versions.
RELEASE_PUBKEY ?=
LDFLAGS := -s -w -X github.com/clbi/emergencycompany/internal/version.Version=$(VERSION) \
	-X github.com/clbi/emergencycompany/internal/release.PublicKey=$(RELEASE_PUBKEY)
BIN := bin
# Use the installed Go version; the dependencies are chosen for go.mod's version.
export GOTOOLCHAIN := local

# socd (Claes' log system, github.com/clbi/proxmoxsoc) is built from a pinned
# version. It needs a newer Go than the rest, which is downloaded when needed.
SOCD_VERSION ?= 19ed1a1386e96f0b9389f7583ab51e8997c6ae73
SOCD_GO ?= go1.26.0

# The web application firewall (ADR 0035, github.com/clbi/SelfImprovingWAF) is
# built from a pinned version with the Go it needs.
WAF_VERSION ?= b643a6aa0eb997f202b1fe5846c87fbe125741ce
WAF_GO ?= go1.27.0

# restic backs up the hosts' workloads (ADR 0014). It is put in the
# services' root directory and in /usr/local/bin.
RESTIC_VERSION ?= v0.18.1

# CCCP (ADR 0017): the CCCP server is built from a pinned version with the Go it
# needs, and the auditing tool (scripts) is downloaded as a zip from the same pinned
# version of the client repo.
CCCP_SERVER_VERSION ?= 596c97aae2cfcfc50ae052638df3f4939ecb5a73
CCCP_SERVER_GO ?= go1.27.0
CCCP_TOOL_VERSION ?= 94d2fa5cb8f2feb29b1d44a0a668a7d0fc3a0d73

# The answer file for Windows, the list of programs and the script that installs
# them are shared with clbi/unattended-installer (ADR 0030). The copies in
# internal/unattended are committed; "make unattended-installer" renews them.
UNATTENDED_INSTALLER_VERSION ?= 73722451f9279f65da9d9feb4dd8b40ad21c2cf6

# Syft lists what is in the image, the container images and the programs, for the
# release's SBOM (ADR 0038). It is built with the Go it needs.
SYFT_VERSION ?= v1.58.0
SYFT_GO ?= go1.27.0

.PHONY: all build export usb windows klienter chattprogram socd waf restic cccp unattended-installer test lint fmt clean image image-test avbilder syft sbom

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

# ec-usb creates the USB stick on the technician's computer (scripts/usb.sh, scripts/usb.ps1).
# It is published in every release.
usb:
	for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		GOOS=$${p%/*} GOARCH=$${p#*/} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(BIN)/ec-usb-$${p%/*}-$${p#*/}$$( [ $${p%/*} = windows ] && echo .exe ) ./cmd/ec-usb || exit 1; \
	done

# ec-export runs at the company beforehand, usually on a Windows computer in the domain.
export:
	for p in windows/amd64 linux/amd64 darwin/arm64; do \
		GOOS=$${p%/*} GOARCH=$${p#*/} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(BIN)/ec-export-$${p%/*}-$${p#*/}$$( [ $${p%/*} = windows ] && echo .exe ) ./cmd/ec-export || exit 1; \
	done

# The client agent and socd-agent for the company's Windows computers (ADR 0008).
# They are put in the services' root directory under /windows, where client management
# hands them out. go install puts cross-compiled programs in GOPATH/bin/windows_amd64.
WINDOWS_GOBIN = $(shell GOTOOLCHAIN=$(SOCD_GO) go env GOPATH)/bin/windows_amd64
# wimboot starts Windows PE at network installation (windeploy).
WIMBOOT_VERSION ?= v2.8.0
WIMBOOT_SHA256 ?= 74d4bf3d09386ccbbe907d9db59030f8cd8c88f7b4ccb799d386f31def11b3fe

# WireGuard for Windows gives the Windows computers their VPN tunnel (ADR 0018).
# Client management hands it out as a package.
WIREGUARD_VERSION ?= 1.1.1
WIREGUARD_SHA256 ?= 7bfed60ad61b785c914b38b61555a975488e1d3ec472dbfb2fcdf498fca75242

# The chat app (Mattermost Desktop) for all computers. Client management
# hands it out and the agent reinstalls it when the version changes. Version and
# checksums change together; see docs/adr/0020-chattprogrammet.md.
MATTERMOST_DESKTOP_VERSION ?= 6.4.3
MATTERMOST_DESKTOP_URL = https://github.com/mattermost/desktop/releases/download/v$(MATTERMOST_DESKTOP_VERSION)
# <upstream file> <name on the USB stick> <directory> <sha256>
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

# The client agent and socd-agent for Mac and Linux (ADR 0015), which
# client management hands out from /klienter in the services' root directory.
# socd-agent is built in the module's directory, because go install cannot put
# cross-compiled programs in GOBIN.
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

waf:
	GOTOOLCHAIN=$(WAF_GO) GOBIN=$(abspath $(BIN)) CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w -X main.version=$(WAF_VERSION)" github.com/clbi/SelfImprovingWAF/cmd/waf@$(WAF_VERSION)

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

unattended-installer:
	scripts/unattended-installer.sh $(UNATTENDED_INSTALLER_VERSION)

test:
	go test -race ./...

lint:
	go vet ./...
	golangci-lint run ./...

fmt:
	gofmt -w .

clean:
	rm -rf $(BIN)

# Builds the bootable USB image (needs root and mkosi). See image/README.md.
image: build socd waf restic cccp windows klienter chattprogram avbilder
	cd image/initrd && mkosi --force build
	cd image && mkosi --force build

# Downloads the container images that go on the USB stick (needs skopeo and zstd).
avbilder:
	scripts/hamta-avbilder.sh image/avbilder.txt out/avbilder

syft:
	mkdir -p out/tools
	GOTOOLCHAIN=$(SYFT_GO) GOBIN=$(abspath out/tools) CGO_ENABLED=0 GOFLAGS=-trimpath \
		go install -ldflags "-s -w" github.com/anchore/syft/cmd/syft@$(SYFT_VERSION)

# The release's SBOM (ADR 0038), after "make image" and with ec-usb and ec-export in
# RELEASE_DIR. Needs root, because the image is mounted. The components below are
# downloaded or copied as they are, so Syft cannot recognise them.
RELEASE_DIR ?= release
sbom: syft
	scripts/sbom.sh out/emergencycompany.raw $(RELEASE_DIR) $(RELEASE_DIR)/ec-sbom.cdx.json \
		-version $(VERSION) -commit $$(git rev-parse HEAD) \
		-module github.com/clbi/emergencycompany=$(VERSION) \
		-module github.com/clbi/proxmoxsoc=$(SOCD_VERSION) \
		-component compliancecheckercrossplatform-cccp=$(CCCP_TOOL_VERSION)=pkg:github/clbi/compliancecheckercrossplatform-cccp@$(CCCP_TOOL_VERSION) \
		-component unattended-installer=$(UNATTENDED_INSTALLER_VERSION)=pkg:github/clbi/unattended-installer@$(UNATTENDED_INSTALLER_VERSION) \
		-component mattermost-desktop=$(MATTERMOST_DESKTOP_VERSION)=pkg:github/mattermost/desktop@v$(MATTERMOST_DESKTOP_VERSION) \
		-component wireguard-windows=$(WIREGUARD_VERSION)=pkg:generic/wireguard-windows@$(WIREGUARD_VERSION) \
		-component wimboot=$(WIMBOOT_VERSION)=pkg:github/ipxe/wimboot@$(WIMBOOT_VERSION)

# Boots the image in QEMU and installs it on an empty disk.
image-test:
	python3 image/test.py

# The whole rebuild: conductor and host in QEMU, the whole plan and checks
# from a client (needs root and KVM). See image/e2e/e2e.py.
image-e2e:
	python3 image/e2e/e2e.py
