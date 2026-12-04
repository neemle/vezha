#!/usr/bin/env bash
# Build everything the local stack runs from the CURRENT tree, one heavy job at a time.
#
#   ci/e2e-local/build.sh backend        release vezha-backend + mock-agent (glibc, in a rust:<pin>-bookworm container)
#   ci/e2e-local/build.sh spa            the Angular SPA (node container, built from a tmpfs copy)
#   ci/e2e-local/build.sh agent-linux    the Linux agent, the steps of docker/Dockerfile.agent-linux (musl, static, --features enigo)
#   ci/e2e-local/build.sh agent-windows  the Windows agent (x86_64-pc-windows-gnu cross-build, +crt-static, NO enigo)
#   ci/e2e-local/build.sh images         the runtime images (backend, agent, snmpd) from the binaries above
#   ci/e2e-local/build.sh all            all of the above, in this order
#
# Every build container is named e2e-build-*, runs with --memory (default 12g) and --rm, and writes
# only to the named volume $E2E_CARGO_VOLUME (default e2e-cargo: registry + target dirs) and to
# $E2E_STATE_DIR (the finished artefacts). The repository is mounted READ-ONLY.
# `build.sh clean-target` runs `cargo clean --target-dir` on this harness's target dirs (the volume
# itself is never removed here).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

mkdir -p "$E2E_STATE_DIR/bin" "$E2E_STATE_DIR/wwwroot"

cargo_run() {  # name image workdir shell-script
  local name="$1" image="$2" workdir="$3" script="$4"
  require_free_memory 16
  docker run --rm --name "e2e-build-$name" --memory "$BUILD_MEMORY" \
    -v "$SRC:/src:ro" -v "$CARGO_VOLUME:/cargo" -v "$STATE/bin:/out" \
    -e CARGO_HOME=/cargo/home -e "CARGO_BUILD_JOBS=$BUILD_JOBS" -e CARGO_TERM_COLOR=never \
    -w "$workdir" "$image" sh -c "$script"
}

build_backend() {
  log "backend: cargo build --release --locked -p vezha-backend -p mock-agent ($RUST_IMAGE)"
  cargo_run backend "$RUST_IMAGE" /src/rust-backend '
    export CARGO_TARGET_DIR=/cargo/target/backend
    cargo build --release --locked -p vezha-backend -p mock-agent &&
    cp "$CARGO_TARGET_DIR/release/vezha-backend" "$CARGO_TARGET_DIR/release/mock-agent" /out/ &&
    ls -l /out/vezha-backend /out/mock-agent'
}

build_spa() {
  log "spa: npm ci && npm run build ($NODE_IMAGE), from a tmpfs copy"
  require_free_memory 16
  docker run --rm --name e2e-build-spa --memory 4g --tmpfs /work:exec,size=3g \
    -v "$SRC/frontend:/src:ro" -w /work "$NODE_IMAGE" sh -c \
    'cp -r /src/. . && npm ci --no-audit --no-fund >&2 && npm run build >&2 && tar -C dist/vezha/browser -cf - .' \
    > "$E2E_STATE_DIR/spa.tar"
  mkdir -p "$E2E_STATE_DIR/wwwroot"   # extracted over the old one (a stale hashed file is harmless; delete .state by hand to start clean)
  tar -C "$E2E_STATE_DIR/wwwroot" -xf "$E2E_STATE_DIR/spa.tar"
  log "spa: $(find "$E2E_STATE_DIR/wwwroot" -type f | wc -l) files"
}

build_agent_linux() {
  log "agent-linux: the steps of docker/Dockerfile.agent-linux ($RUST_ALPINE_IMAGE)"
  cargo_run agent-linux "$RUST_ALPINE_IMAGE" /src/agent '
    set -eu
    apk add --no-cache musl-dev openssl-dev openssl-libs-static protobuf-dev protoc pkgconf \
      libxcb-dev libxcb-static libx11-dev libx11-static libxext-dev libxext-static libxtst-dev libxtst-static \
      libxi-dev libxi-static libxkbcommon-dev libxkbcommon-static libxfixes-dev libxinerama-dev libxdmcp-dev \
      libbsd-static xdotool-dev perl make gcc wget xz autoconf automake libtool xorgproto util-macros >/dev/null
    cd /tmp
    wget -q https://xorg.freedesktop.org/archive/individual/lib/libXau-1.0.11.tar.xz
    tar xf libXau-1.0.11.tar.xz && cd libXau-1.0.11
    ./configure --prefix=/usr --enable-static --disable-shared >/dev/null && make >/dev/null && make install >/dev/null
    cd /tmp
    wget -q https://github.com/jordansissel/xdotool/releases/download/v3.20211022.1/xdotool-3.20211022.1.tar.gz
    tar xf xdotool-3.20211022.1.tar.gz && cd xdotool-3.20211022.1
    make libxdo.a CFLAGS="-fPIC -I/usr/include" >/dev/null && cp libxdo.a /usr/lib/
    rustup target add x86_64-unknown-linux-musl
    cd /src/agent
    export CARGO_TARGET_DIR=/cargo/target/agent-linux
    export OPENSSL_STATIC=1 OPENSSL_DIR=/usr CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=cc
    export RUSTFLAGS="-C link-arg=-lX11 -C link-arg=-lxcb -C link-arg=-lXau -C link-arg=-lXdmcp -C link-arg=-lXinerama -C link-arg=-lXi -C link-arg=-lXext -C link-arg=-lXfixes -C link-arg=-lXtst -C link-arg=-lxkbcommon -C link-arg=-lxcb-shm -C link-arg=-lxcb-randr"
    cargo build --release --locked --features enigo --target x86_64-unknown-linux-musl
    cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/vezha-agent" /out/vezha-agent-linux
    ls -l /out/vezha-agent-linux'
}

build_agent_windows() {
  log "agent-windows: cross-build x86_64-pc-windows-gnu ($RUST_IMAGE + mingw-w64), +crt-static, no enigo (no input injection on the host)"
  cargo_run agent-windows "$RUST_IMAGE" /src/agent '
    set -eu
    apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64 >/dev/null
    rustup target add x86_64-pc-windows-gnu
    export CARGO_TARGET_DIR=/cargo/target/agent-windows
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
    export RUSTFLAGS="-C target-feature=+crt-static"
    cargo build --release --locked --target x86_64-pc-windows-gnu
    cp "$CARGO_TARGET_DIR/x86_64-pc-windows-gnu/release/vezha-agent.exe" /out/vezha-agent.exe
    ls -l /out/vezha-agent.exe'
}

build_images() {
  [ -f "$E2E_STATE_DIR/bin/vezha-backend" ] || die "no backend binary: build.sh backend first"
  [ -f "$E2E_STATE_DIR/bin/vezha-agent-linux" ] || die "no Linux agent binary: build.sh agent-linux first"
  [ -f "$E2E_STATE_DIR/wwwroot/index.html" ] || die "no SPA: build.sh spa first"
  local ctx="$E2E_STATE_DIR/ctx"
  mkdir -p "$ctx/geoip" "$ctx/wwwroot"
  cp "$E2E_STATE_DIR/bin/vezha-backend" "$E2E_STATE_DIR/bin/vezha-agent-linux" "$ctx/"
  cp -r "$E2E_STATE_DIR/wwwroot/." "$ctx/wwwroot/"
  cp "$E2E_DIR"/Dockerfile.* "$E2E_DIR/agent-entry.sh" "$E2E_DIR/snmpd.conf" "$ctx/"
  cp "$REPO_ROOT"/docker/geoip/*.mmdb "$ctx/geoip/" 2>/dev/null || true
  docker build -q -f "$STATE/ctx/Dockerfile.backend" -t "$E2E_PREFIX-backend:local" "$STATE/ctx"
  docker build -q -f "$STATE/ctx/Dockerfile.agent" -t "$E2E_PREFIX-agent:local" "$STATE/ctx"
  docker build -q -f "$STATE/ctx/Dockerfile.snmpd" -t "$E2E_PREFIX-snmpd:local" "$STATE/ctx"
  docker build -q -f "$STATE/ctx/Dockerfile.tools" -t "$E2E_PREFIX-tools:local" "$STATE/ctx"
  log "images: $(docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep "^$E2E_PREFIX-" | tr '\n' ' ')"
}

clean_target() {
  for t in backend agent-linux agent-windows; do
    docker run --rm --name "e2e-build-clean-$t" -v "$SRC:/src:ro" -v "$CARGO_VOLUME:/cargo" -e CARGO_HOME=/cargo/home \
      -w /src/rust-backend "$RUST_IMAGE" sh -c "[ -d /cargo/target/$t ] && cargo clean --target-dir /cargo/target/$t || true"
  done
}

case "${1:-all}" in
  backend) build_backend ;;
  spa) build_spa ;;
  agent-linux) build_agent_linux ;;
  agent-windows) build_agent_windows ;;
  images) build_images ;;
  clean-target) clean_target ;;
  all) build_backend; build_spa; build_agent_linux; build_agent_windows; build_images ;;
  *) die "usage: build.sh backend|spa|agent-linux|agent-windows|images|clean-target|all" ;;
esac
