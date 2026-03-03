#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_DIR="$REPO_ROOT/agent"
OUT_DIR="$REPO_ROOT/dist"

mkdir -p "$OUT_DIR"

echo "Building vezha-agent for macOS (aarch64)..."
cargo build --release --manifest-path "$AGENT_DIR/Cargo.toml"

BINARY="$AGENT_DIR/target/release/vezha-agent"
cp "$BINARY" "$OUT_DIR/vezha-agent"

echo "Done: $OUT_DIR/vezha-agent"
ls -lh "$OUT_DIR/vezha-agent"
