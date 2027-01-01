#!/bin/sh
# Exercise the local image's default command and bundled Linux agents.
# Usage: deploy/smoke-image.sh IMAGE [ARCH ...]   (default: amd64 arm64)
set -eu
image=${1:?supply a local opsx image}
shift
if [ "$#" -eq 0 ]; then
    set -- amd64 arm64
fi

cid=$(docker run --pull=never --network=none --detach "$image")
trap 'docker rm -fv "$cid" >/dev/null' EXIT
trap 'exit 1' HUP INT TERM

# The test container has no external interfaces. Never print its init token.
attempt=0
until docker exec "$cid" wget -qO- --no-check-certificate -T 2 https://127.0.0.1:8443/readyz 2>/dev/null |
    grep -q '"status":"ready"'; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ] || [ "$(docker inspect -f '{{.State.Running}}' "$cid")" != true ]; then
        echo "Default startup did not reach /readyz" >&2
        exit 1
    fi
    sleep 1
done
# Emulation can hide a server binary built for the wrong image platform.
platform=$(docker image inspect -f '{{.Architecture}}' "$image")
docker exec "$cid" sh -ec '
    platform=$1
    shift
    for arch do
        if [ "$arch" = "$platform" ] && ! cmp -s /usr/local/bin/opsx "$OPSX_BIN_DIR/opsx-linux-$arch"; then
            echo "Server differs from the bundled linux/$arch binary" >&2
            exit 1
        fi
        agent="${OPSX_AGENT_BIN_DIR:?}/opsx-agent-linux-$arch"
        if ! [ -r "$agent" ] || ! [ -s "$agent" ]; then
            echo "Missing bundled agent for linux/$arch" >&2
            exit 1
        fi
    done
' sh "$platform" "$@"
