#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VERSION="${VERSION:-$(git describe --tags --exact-match --match 'v[0-9]*' 2>/dev/null || true)}"
NORMALIZED="$(go run ./scripts/build-version "$VERSION")"
VERSION="${VERSION:-$NORMALIZED}"
COMMIT="${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}"
DATE="${DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}"
PKG_VER="github.com/suaniao-tech/opsx/internal/version"
LDFLAGS="-s -w -X ${PKG_VER}.Version=${NORMALIZED} -X ${PKG_VER}.Commit=${COMMIT} -X ${PKG_VER}.BuildDate=${DATE}"

ARCHES=("amd64" "arm64" "loong64")
mkdir -p bin/release

echo "==> Building opsx ${VERSION} (${COMMIT}, ${DATE})"

for arch in "${ARCHES[@]}"; do
  echo "==> Building linux/${arch}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -buildvcs=false -ldflags "${LDFLAGS}" -o "bin/opsx-linux-${arch}" ./cmd/opsx
  CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" go build -buildvcs=false -ldflags "${LDFLAGS}" -o "bin/opsx-agent-linux-${arch}" ./cmd/opsx-agent

  pkg_dir="bin/release/opsx-${VERSION}-linux-${arch}"
  rm -rf "${pkg_dir}"
  mkdir -p "${pkg_dir}"
  cp "bin/opsx-linux-${arch}" "${pkg_dir}/opsx"
  cp "bin/opsx-agent-linux-${arch}" "${pkg_dir}/opsx-agent"
  [ -f LICENSE ] && cp LICENSE "${pkg_dir}/LICENSE"
  [ -f README.md ] && cp README.md "${pkg_dir}/README.md"
  tar -czf "bin/release/opsx-${VERSION}-linux-${arch}.tar.gz" -C bin/release "opsx-${VERSION}-linux-${arch}"
  rm -rf "${pkg_dir}"
done

if command -v sha256sum >/dev/null 2>&1; then
  (cd bin && sha256sum opsx-linux-* opsx-agent-linux-* release/*.tar.gz > SHA256SUMS)
elif command -v shasum >/dev/null 2>&1; then
  (cd bin && shasum -a 256 opsx-linux-* opsx-agent-linux-* release/*.tar.gz > SHA256SUMS)
fi

echo "==> Release artifacts ready under bin/ and bin/release/"
cat bin/SHA256SUMS
