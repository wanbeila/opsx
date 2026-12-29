VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

PKG_VER := github.com/suaniao-tech/opsx/internal/version
LDFLAGS := -s -w -X $(PKG_VER).Version=$(VERSION) -X $(PKG_VER).Commit=$(COMMIT) -X $(PKG_VER).BuildDate=$(DATE)

.PHONY: ui test vet build release clean

ui:
	cd web && npm run build
	rm -rf internal/ui/dist
	cp -R web/dist internal/ui/dist

vet:
	go vet ./...

test: vet
	go test ./...
	cd web && npx tsc --noEmit

build:
	CGO_ENABLED=0 go build -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/opsx ./cmd/opsx
	CGO_ENABLED=0 go build -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/opsx-agent ./cmd/opsx-agent

release: ui
	VERSION="$(VERSION)" COMMIT="$(COMMIT)" DATE="$(DATE)" bash scripts/build-release.sh

clean:
	rm -rf bin/release bin/SHA256SUMS
