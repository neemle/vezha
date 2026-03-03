#!/usr/bin/env sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)

IMAGE_TAG="${1:-vezha-prod:latest}"

detect_platform() {
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) echo "linux/amd64" ;;
    arm64|aarch64) echo "linux/arm64" ;;
    *) echo "linux/amd64" ;;
  esac
}

PLATFORM="${PLATFORM:-$(detect_platform)}"

echo "Building ${IMAGE_TAG} for ${PLATFORM} using Dockerfile.production"
docker buildx build \
  --load \
  --platform "${PLATFORM}" \
  --file "${REPO_ROOT}/Dockerfile.production" \
  --tag "${IMAGE_TAG}" \
  "${REPO_ROOT}"

echo "Built image: ${IMAGE_TAG}"
