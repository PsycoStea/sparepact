#!/usr/bin/env bash
# Builds the Docker image (docs/research/mac-pkg-and-docker.md) with Podman:
#
#   scripts/build-docker.sh <version> <x86_64 agent> <aarch64 agent> [--push]
#
# Builds localhost/sparepact-agent:<version>, a manifest list for
# linux/amd64 and linux/arm64 from the given Linux agents (the files the
# manifest names). --push pushes it to Docker Hub as
# docker.io/psycostea/sparepact-agent:<version> and :latest (needs
# `podman login docker.io`; the auth file is ~/.config/containers/auth.json).
set -euo pipefail

[[ $# == 3 || ( $# == 4 && "$4" == --push ) ]] || { echo "usage: $0 <version> <x86_64 agent> <aarch64 agent> [--push]" >&2; exit 2; }
version="$1" amd64="$2" arm64="$3" push="${4:-}"
image="docker.io/psycostea/sparepact-agent"
local="localhost/sparepact-agent:$version"
for f in "$amd64" "$arm64"; do [[ -f "$f" ]] || { echo "no agent at $f" >&2; exit 1; }; done
command -v podman >/dev/null || { echo "podman not found: sudo apt install podman" >&2; exit 1; }
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
# crun asks systemd for the container's cgroup over the user bus; a desktop
# session's own bus (the build machine's VNC one) can't answer, so always use it.
if [[ -S "$XDG_RUNTIME_DIR/bus" ]]; then
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
fi
export REGISTRY_AUTH_FILE="${REGISTRY_AUTH_FILE:-$HOME/.config/containers/auth.json}"

repo="$(cd "$(dirname "$0")/.." && pwd)"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp "$amd64" "$ctx/sparepact-agent-amd64"
cp "$arm64" "$ctx/sparepact-agent-arm64"
mkdir "$ctx/data"

podman manifest rm "$local" >/dev/null 2>&1 || true
podman build -q --platform linux/amd64,linux/arm64 --build-arg VERSION="$version" \
  --manifest "$local" -f "$repo/packaging/docker/Containerfile" "$ctx" >&2
# The amd64 image must say the release's version (arm64 can't run here
# without emulation; it holds the aarch64 file the manifest names).
said="$(podman run --rm --platform linux/amd64 "$local" --version 2>/dev/null || true)"
[[ "$said" == "sparepact-agent $version" ]] || { echo "the amd64 image says '$said', not $version" >&2; exit 1; }
if [[ "$push" == --push ]]; then
  for tag in "$version" latest; do
    podman manifest push -q --all "$local" "docker://$image:$tag" >&2
  done
  echo "$image:$version"
else
  echo "$local"
fi
