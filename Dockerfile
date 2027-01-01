# syntax=docker/dockerfile:1

# Stage 1: Build embedded React Web UI
FROM --platform=$BUILDPLATFORM node:24-alpine AS web-builder
WORKDIR /src/web

COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY web/ ./
RUN npm run build

# Stage 2: Build pure-Go static opsx binaries
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS go-builder
WORKDIR /src

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=""
ARG COMMIT="unknown"
ARG BUILD_DATE=""
# Cross-compiled binaries placed in /opt/opsx/bin for offline bundle export
# and SSH agent installation. Set to "" for a minimal ~50MB image.
ARG BUNDLE_ARCHES="amd64 arm64"
ARG GOPROXY

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY gen/ ./gen/
COPY internal/ ./internal/
COPY scripts/build-version/ ./scripts/build-version/
COPY --from=web-builder /src/web/dist ./internal/ui/dist

RUN set -eu; \
    normalized="$(go run ./scripts/build-version "${VERSION}")"; \
    build_date="${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"; \
    pkg="github.com/suaniao-tech/opsx/internal/version"; \
    ldflags="-s -w -X ${pkg}.Version=${normalized} -X ${pkg}.Commit=${COMMIT} -X ${pkg}.BuildDate=${build_date}"; \
    mkdir -p /out/bin; \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-amd64}" \
      go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o /out/opsx ./cmd/opsx; \
    for arch in ${BUNDLE_ARCHES}; do \
      CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
        go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o "/out/bin/opsx-linux-${arch}" ./cmd/opsx; \
      CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" \
        go build -trimpath -buildvcs=false -ldflags "${ldflags}" -o "/out/bin/opsx-agent-linux-${arch}" ./cmd/opsx-agent; \
    done

# Stage 3: Minimal runtime image
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -g 1000 opsx \
 && adduser -D -u 1000 -G opsx opsx \
 && mkdir -p /var/lib/opsx/server /opt/opsx/bin \
 && chown -R 1000:1000 /var/lib/opsx /opt/opsx

COPY --from=go-builder /out/opsx /usr/local/bin/opsx
COPY --from=go-builder /out/bin/ /opt/opsx/bin/

ENV TZ=Asia/Shanghai \
    OPSX_BIN_DIR=/opt/opsx/bin \
    OPSX_AGENT_BIN_DIR=/opt/opsx/bin

EXPOSE 8443 9443
VOLUME ["/var/lib/opsx"]

USER 1000:1000
ENTRYPOINT ["/usr/local/bin/opsx"]
# Loopback is for local testing only. For deployment, supply the full server
# command below with --advertise set to the reachable site host and port.
CMD ["server", "--listen=:8443", "--advertise=127.0.0.1:8443", "--data-dir=/var/lib/opsx/server", "--master-key-file=/var/lib/opsx/master.key"]
