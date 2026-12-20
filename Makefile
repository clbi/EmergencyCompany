VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/clbi/emergencycompany/internal/version.Version=$(VERSION)
BIN := bin
# Använd den installerade Go-versionen; beroendena är valda för go.mod:s version.
export GOTOOLCHAIN := local

.PHONY: all build test lint fmt clean image image-test avbilder

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN)/ ./cmd/...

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
image: build avbilder
	cd image/initrd && mkosi --force build
	cd image && mkosi --force build

# Hämtar containeravbilderna som följer med på USB-minnet (kräver skopeo och zstd).
avbilder:
	scripts/hamta-avbilder.sh image/avbilder.txt out/avbilder

# Startar imagen i QEMU och installerar den på en tom disk.
image-test:
	python3 image/test.py
