#!/usr/bin/env bash
# Stop and remove ONLY this harness's containers and network (compose project "e2e", names e2e-*).
# No force, no volume removal, no image removal, nothing outside the project.
#   ci/e2e-local/down.sh            containers and the network
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ -f "$E2E_STATE_DIR/stack.env" ] || die "no $E2E_STATE_DIR/stack.env: nothing was started from this state dir"
log "compose down (project $COMPOSE_PROJECT; stop, then remove; databases are tmpfs and go with the containers)"
c --profile agents down --remove-orphans
log "what is left with the prefix e2e-:"
docker ps -a --filter "name=^${E2E_PREFIX}-" --format '  container {{.Names}} {{.Status}}'
docker network ls --filter "name=^${E2E_PREFIX}-" --format '  network {{.Name}}'
log "kept on purpose: the named volume $CARGO_VOLUME (cargo cache; remove by hand with docker volume rm if wanted), the images, $E2E_STATE_DIR"
log "the native Windows agent (if you started it) is stopped with: powershell -File ci/e2e-local/windows-agent.ps1 -Action stop"
