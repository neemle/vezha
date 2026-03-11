#!/usr/bin/env bash
# Build vezha-agent for Windows using a Docker cross-build image.
# Usage: ./scripts/build-agent-windows.sh [x64|aarch64]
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
  x64|x86_64|amd64)  RUST_TARGET="x86_64-pc-windows-gnu"; SUFFIX="x86_64" ;;
  aarch64|arm64)      RUST_TARGET="aarch64-pc-windows-gnullvm"; SUFFIX="aarch64" ;;
  *) echo "Error: unsupported architecture '$ARCH' (use x64 or aarch64)" >&2; exit 1 ;;
esac

mkdir -p "$OUT_DIR"

echo "Building vezha-agent for Windows $SUFFIX ($RUST_TARGET)..."
docker buildx build \
  --platform linux/amd64 \
  --file "$REPO_ROOT/docker/Dockerfile.agent-windows" \
  --build-arg "RUST_TARGET=$RUST_TARGET" \
  --target output \
  --output "type=local,dest=$OUT_DIR/windows-$SUFFIX" \
  "$REPO_ROOT"

mv "$OUT_DIR/windows-$SUFFIX/vezha-agent.exe" "$OUT_DIR/vezha-agent-windows-$SUFFIX.exe"
rmdir "$OUT_DIR/windows-$SUFFIX"

echo "Done: $OUT_DIR/vezha-agent-windows-$SUFFIX.exe"
ls -lh "$OUT_DIR/vezha-agent-windows-$SUFFIX.exe"
