#!/usr/bin/env bash
# Build vezha-agent for macOS using a Docker cross-build image (osxcross).
# Usage: ./scripts/build-agent-macos.sh [x64|aarch64]
# Default architecture: current host architecture.
# Optional: EXTRA_CA_DIR=<dir of *.crt files> adds those CA certificates to the build (builds behind a
# TLS-intercepting proxy); passed as `--build-context certs=<dir>`, see the Dockerfile header.
#
# PREREQUISITE: macOS SDK tarball must exist at docker/macos-sdk/MacOSX*.sdk.tar.xz
# See docker/Dockerfile.agent-macos header for instructions on generating it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:-}"
OUT_DIR="$REPO_ROOT/dist"
SDK_DIR="$REPO_ROOT/docker/macos-sdk"

if [ -z "$ARCH" ]; then
  case "$(uname -m)" in
    x86_64|amd64)   ARCH="x64" ;;
    aarch64|arm64)   ARCH="aarch64" ;;
    *)               ARCH="x64" ;;
  esac
fi

case "$ARCH" in
  x64|x86_64|amd64)  RUST_TARGET="x86_64-apple-darwin"; SUFFIX="x86_64" ;;
  aarch64|arm64)      RUST_TARGET="aarch64-apple-darwin"; SUFFIX="aarch64" ;;
  *) echo "Error: unsupported architecture '$ARCH' (use x64 or aarch64)" >&2; exit 1 ;;
esac

# Verify macOS SDK is present
if ! ls "$SDK_DIR"/MacOSX*.sdk.tar.xz 1>/dev/null 2>&1; then
  echo "Error: macOS SDK not found in $SDK_DIR/" >&2
  echo "" >&2
  echo "To cross-compile for macOS you need the macOS SDK tarball." >&2
  echo "On a Mac with Xcode installed:" >&2
  echo "  1) git clone https://github.com/tpoechtrager/osxcross" >&2
  echo "  2) ./osxcross/tools/gen_sdk_package.sh" >&2
  echo "  3) mkdir -p $SDK_DIR" >&2
  echo "  4) cp MacOSX*.sdk.tar.xz $SDK_DIR/" >&2
  exit 1
fi

extra_ca=()
if [ -n "${EXTRA_CA_DIR:-}" ]; then
  [ -d "$EXTRA_CA_DIR" ] || { echo "Error: EXTRA_CA_DIR is not a directory: $EXTRA_CA_DIR" >&2; exit 1; }
  extra_ca=(--build-context "certs=$EXTRA_CA_DIR")
fi

mkdir -p "$OUT_DIR"

echo "Building vezha-agent for macOS $SUFFIX ($RUST_TARGET)..."
docker buildx build \
  --platform linux/amd64 \
  --file "$REPO_ROOT/docker/Dockerfile.agent-macos" \
  --build-arg "RUST_TARGET=$RUST_TARGET" \
  ${extra_ca[@]+"${extra_ca[@]}"} \
  --target output \
  --output "type=local,dest=$OUT_DIR/macos-$SUFFIX" \
  "$REPO_ROOT"

mv "$OUT_DIR/macos-$SUFFIX/vezha-agent" "$OUT_DIR/vezha-agent-macos-$SUFFIX"
rmdir "$OUT_DIR/macos-$SUFFIX"

echo "Done: $OUT_DIR/vezha-agent-macos-$SUFFIX"
ls -lh "$OUT_DIR/vezha-agent-macos-$SUFFIX"
