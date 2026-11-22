# vezha-agent

The Vezha host agent (Rust). This file holds only what is not obvious from the code; the platform
specification lives in the tracker.

## Reconnect pacing (VEZHA-250)

The stream loop (`src/grpc/stream.rs`, `run_agent_loop`) reconnects for ever. How long it waits
between connections is decided by `src/grpc/reconnect.rs`:

| The stream ended by | Wait before the next connection |
| --- | --- |
| a close, a transport error, a refused connection | 5 s, always (unchanged) |
| `SessionEvicted`, the first of a series | 30 s, +/- 20 % jitter |
| `SessionEvicted`, each further consecutive one | doubles (60 s, 120 s, 240 s), nominal cap 5 min, +/- 20 % jitter |

A series of consecutive evictions ends when a connection stays up for 10 min; the next eviction
then counts as the first again. A short connection that ends some other way does not end it. The
constants are named and documented in `reconnect.rs`; the jitter comes from the agent's existing
`rand` dependency. The server's per-server eviction breaker (VEZHA-175) stays as the safety net:
fielded agents cannot be changed, so the server must not rely on this behaviour.

## OWNER DECISION (open, NOT implemented): cross-node eviction

Status: decision text only (VEZHA-250, part 2). No code, no proto change, no backend change.

The gap. The ingress evicts a replaced stream only inside ONE ingress process: when the same server
id opens a second stream on the same node, the node sends `SessionEvicted` to the older one. If the
same server id connects to TWO ingress nodes, each node keeps its stream, both publish telemetry to
Redis and NATS, and the last write wins. `stack/stack.yml` runs one ingress service with no
replicas and no `update_config`, so there is one task and Swarm's default update order
(`stop-first`: the old task stops before the new one starts) leaves no overlap. This can therefore
only happen if an ingress update is changed to `start-first` (old and new task up together for a
moment) or after the ingress is scaled out in the future.

The proposal. When a node admits a stream it publishes `vezha.agent.registered.<server>` on NATS
with its node id and a generation (the stream's admission counter or timestamp). Every node
subscribes; a node that holds a local stream for that server id with an older generation and a
different node id evicts it, through the same code path as the local eviction (including the same
per-server eviction breaker), so a flapping pair is still throttled the same way.

The owner decides whether ingress will ever run more than one replica:

- Option A, ingress stays a single replica (the current stack). Do nothing now. With the
  default `stop-first` update there is no window; with `start-first` two streams of one server id
  may coexist briefly, and then the agent-side backoff of this ticket and the server breaker
  bound the damage. Revisit if the stack changes. Cost: none. Risk: only if the update order is
  changed to `start-first` or ingress is scaled: a duplicate stream then persists until one side
  drops.
- Option B, ingress will be scaled (or the update window is judged unacceptable). Implement the NATS
  registration event above as its own ticket before the first scale-out, with a fake-node test
  (two nodes, one NATS) and the breaker shared per node. Cost: one new subject, a generation on
  admission, one subscriber per node, tests. Risk: a NATS outage delays cross-node eviction (fail
  open: streams are kept, as today); clock-based generations need care, a counter per server id
  held in Redis does not.
- Option C, ingress will be scaled and a NATS subject is not wanted. Pin the agents of a server id
  to one node (sticky routing by server id at the load balancer). Cost: load balancer
  configuration, no code. Risk: the balancer must see the server id (the agent sends it in the
  Hello message of the stream, which a layer-4 or HTTP/2 balancer does not read), so this would
  need the id in a header or the TLS server name first.

Until the owner decides, nothing here is built.
