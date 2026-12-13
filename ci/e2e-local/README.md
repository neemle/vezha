# e2e-local: the whole platform on one machine, with real agents

A repeatable local stack for real end-to-end checks that the unit and database tiers cannot give:
the seven backend MODEs, PostgreSQL, TimescaleDB, Redis, NATS, MinIO and a real Keycloak, the SPA
served by `business-api`, five Linux agent "hosts" with different personalities, and (optionally)
one native Windows agent. Nothing here is a production artefact and nothing in `stack/` is read or
changed: every credential is generated at run time into `$E2E_STATE_DIR/stack.env` (never committed).

```
build.sh   -> binaries + images from the CURRENT tree      (needs network; Docker; ~20-40 min cold)
up.sh      -> infrastructure, backend MODEs, bootstrap, agents
api.sh     -> call the API as the generated test user (Bearer token)
down.sh    -> stop and remove only the e2e-* containers and the e2e-net network
windows-agent.ps1 -> the native Windows agent as a normal user process (optional): start | run | status | stop
mint-otp.sh -> one join code (a cluster holds ONE outstanding code: minting replaces the previous one)
stack.sh   -> docker compose of the project with the generated env files (never `up` an enrolled agent)
sample.sh / soak-report.sh -> CPU/RSS of every e2e-* container, Postgres connections, NATS slow consumers
```

Known harness facts: MinIO is behind the compose profile `s3` because `minio/minio` and `minio/mc` could not be
pulled on 2026-12-04; a container recreated by compose loses its enrolment (up.sh starts enrolled agents with
`docker start` and reconnects a recreated one); only the first server of a cluster gets the trial licence, so the
others need `POST /api/platform-admin/servers/<id>/issue-license` (`{"level":"Level360","startDate":"2025-01-01","endDate":"2031-12-31"}`)
before their agents send telemetry.

## What runs

| Container | Role |
|---|---|
| `e2e-postgres`, `e2e-timescaledb`, `e2e-redis`, `e2e-nats`, `e2e-minio` | infrastructure; data on tmpfs (nothing persists, nothing to clean) |
| `e2e-keycloak` | the real Keycloak 26.1 with `docker/keycloak/vezha-realm.json` imported unchanged |
| `e2e-business-api`, `e2e-enrollment`, `e2e-ingress`, `e2e-live-view`, `e2e-alert-evaluator`, `e2e-notifications`, `e2e-audit-export` | one container per `MODE`, as `stack/stack.yml` |
| `e2e-agent-web01` | plain host |
| `e2e-agent-docker01` (+ `e2e-app-nginx`, `e2e-app-redis` in its network namespace) | Docker socket mounted `:ro` (the mount flag does not make the Docker API read-only), discovery on, `nginx_status` / `redis_info` / `probe_tcp` / `probe_http` collectors |
| `e2e-agent-stats01` | a statsd emitter and a `statsd` collector |
| `e2e-agent-log01` | a log writer that rotates the file every 60 lines and a `log_parse` collector |
| `e2e-agent-snmp01` + `e2e-snmpd` | `snmp_system` and `snmp_if_mib` against an SNMP v2c target (fixed IP: the SNMP source takes an address, not a name) |
| `e2e-webhook` | an HTTPS receiver with a self-signed certificate (see "Webhooks" below) |

Published on `127.0.0.1` only: SPA and API `8080`, Keycloak `8180` (the realm's public client allows
exactly these origins, and the SPA needs `localhost` for `crypto.subtle`), enrolment `15101`, ingress `15102`.
Memory limits sum to about 8 GiB (`docker stats`); every build container is limited to 12 GiB.

## Repeat it

```sh
export E2E_STATE_DIR=$HOME/e2e-state          # generated env, binaries, SPA (outside git); default ci/e2e-local/.state
ci/e2e-local/build.sh all                      # or the parts: backend | spa | agent-linux | agent-windows | images
ci/e2e-local/up.sh                             # WITHOUT the secret key file: channel create must answer 503 with a notice
ci/e2e-local/up.sh --with-keys                 # recreates only the backend with VEZHA_SECRET_KEYS_FILE set
```

Open `http://localhost:8080`. The test user is `E2E_USER_NAME` of `stack.env` (a platform-admin in the
`vezha` realm; its random password is in the same file). `ci/e2e-local/api.sh GET /api/auth/me` calls the API
without a browser.

Memory etiquette (the Docker VM is shared): `build.sh` and `up.sh` stop when more than 16-18 GiB are in use by
running containers (`E2E_...` limits in `lib.sh`); `build.sh` runs one heavy container at a time.

## Windows agent (optional, normal user, not elevated)

```sh
ci/e2e-local/build.sh agent-windows
powershell -File ci/e2e-local/windows-agent.ps1 -Action start -StateDir "$E2E_STATE_DIR"   # needs a fresh code: see mint below
powershell -File ci/e2e-local/windows-agent.ps1 -Action stop  -StateDir "$E2E_STATE_DIR"
```

The script never installs a service, never touches the registry or the firewall, and points the agent's
`ProgramData` at a throw-away directory with a stub `agent.toml` so that a machine that already runs a real
agent keeps its credentials (see the header of the script). Join codes live 10 minutes: mint one with
`api.sh POST /api/clusters/<cluster-id>/servers/generate-otp '{}'` and write the `otp` into `$E2E_STATE_DIR/win-otp`.

## Webhooks

`HttpClient` of the notification adapter is HTTPS-only, trusts the public web roots only and refuses private
addresses unless the deployment lists the network in `NOTIFY_ALLOW_PRIVATE_NETWORKS` (`E2E_NOTIFY_PRIVATE` in
`stack.env`, empty by default). The local receiver therefore proves the refusal paths and the delivery history,
not a 2xx delivery: a successful delivery needs a public HTTPS endpoint with a real certificate.

## Tear down

`down.sh` removes only this project's containers and network (no force, no volume or image removal). The named
volume `e2e-cargo` (cargo registry and target dirs) is kept on purpose; `build.sh clean-target` runs
`cargo clean --target-dir` on the three target dirs inside it. Delete `$E2E_STATE_DIR` by hand when done.
