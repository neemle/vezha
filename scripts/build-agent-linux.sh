#!/usr/bin/env bash
# Build vezha-agent for Linux using a Docker cross-build image.
# Usage: ./scripts/build-agent-linux.sh [x64|aarch64]
# Default architecture: current host architecture.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:-}"
OUT_DIR="$REPO_ROOT/dist"

if [ -z "$ARCH" ]; then
  case "$(uname -m)" in
    x86_64|amd64)   ARCH="x64" ;;
    aarch64|arm64)   ARCH="aarch64" ;;
    *)               ARCH="x64" ;;
  esac
fi

case "$ARCH" in
  x64|x86_64|amd64)  PLATFORM="linux/amd64"; SUFFIX="x86_64" ;;
  aarch64|arm64)      PLATFORM="linux/arm64"; SUFFIX="aarch64" ;;
  *) echo "Error: unsupported architecture '$ARCH' (use x64 or aarch64)" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"

echo "Building vezha-agent for Linux $SUFFIX ($PLATFORM)..."
docker buildx build \
  --platform "$PLATFORM" \
  --file "$REPO_ROOT/docker/Dockerfile.agent-linux" \
  --target output \
  --output "type=local,dest=$OUT_DIR/linux-$SUFFIX" \
  "$REPO_ROOT"

mv "$OUT_DIR/linux-$SUFFIX/vezha-agent" "$OUT_DIR/vezha-agent-linux-$SUFFIX"
rmdir "$OUT_DIR/linux-$SUFFIX"
chmod +x "$OUT_DIR/vezha-agent-linux-$SUFFIX"

echo "Done: $OUT_DIR/vezha-agent-linux-$SUFFIX"
ls -lh "$OUT_DIR/vezha-agent-linux-$SUFFIX"
