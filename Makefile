VERSION ?= $(shell git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

PKG_VER := github.com/suaniao-tech/opsx/internal/version
LDFLAGS := -s -w -X $(PKG_VER).Version=$$normalized -X $(PKG_VER).Commit=$(COMMIT) -X $(PKG_VER).BuildDate=$(DATE)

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
	normalized=$$(go run ./scripts/build-version "$(VERSION)") && \
	CGO_ENABLED=0 go build -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/opsx ./cmd/opsx && \
	CGO_ENABLED=0 go build -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/opsx-agent ./cmd/opsx-agent

release: ui
	VERSION="$(VERSION)" COMMIT="$(COMMIT)" DATE="$(DATE)" bash scripts/build-release.sh

clean:
	rm -rf bin/release bin/SHA256SUMS
