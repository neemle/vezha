#!/bin/sh
# Entrypoint of a Linux agent "host". Enrols once (the one-time code comes from the environment, never
# the command line), then adds the collectors of the host's PERSONALITY and runs the agent.
#
#   VEZHA_OTP          one-time join code (only needed until the first successful join)
#   CLUSTER_ID         cluster to join
#   ENROLL_URL         http://e2e-enrollment:8080   (plain http: the stack is loopback/internal only)
#   INGRESS_URL        http://e2e-ingress:8080
#   PERSONALITY        plain | docker | statsd | logtail | snmp
#   SNMP_TARGET_IP     the snmpd container's fixed IP (the SNMP source takes an address, not a name)
set -eu

CONF=/etc/vezha
DATA=/var/lib/vezha
mkdir -p "$CONF/collectors" "$DATA"

if [ ! -f "$CONF/agent.toml" ]; then
  echo "[entry] joining $CLUSTER_ID as $(hostname) (personality ${PERSONALITY:-plain})"
  if [ -n "${RECONNECT_SERVER_ID:-}" ]; then
    echo "[entry] reconnecting as the known server $RECONNECT_SERVER_ID"
    vezha-agent reconnect --server-id "$RECONNECT_SERVER_ID" --endpoint "$ENROLL_URL" --ingress-endpoint "$INGRESS_URL" \
      --allow-insecure-transport
  else
    vezha-agent join --cluster-id "$CLUSTER_ID" --endpoint "$ENROLL_URL" --ingress-endpoint "$INGRESS_URL" \
      --allow-insecure-transport
  fi
  unset VEZHA_OTP
  case "${PERSONALITY:-plain}" in
    docker)
      cat >> "$CONF/agent.toml" <<'EOF'

[discovery]
enabled = true
interval_secs = 60

[collectors.web_stub]
definition = "nginx_status"
enabled = true
target = "http://127.0.0.1:8081"
interval_secs = 10

[collectors.cache_info]
definition = "redis_info"
enabled = true
target = "127.0.0.1:6379"
interval_secs = 10

[collectors.ports]
definition = "probe_tcp"
enabled = true
series_budget = 20
targets = [
  { name = "nginx", address = "127.0.0.1:8081" },
  { name = "redis", address = "127.0.0.1:6379" },
  { name = "closed", address = "127.0.0.1:9" },
]

[collectors.site]
definition = "probe_http"
enabled = true
series_budget = 20
targets = [
  { name = "nginx_root", address = "http://127.0.0.1:8081/basic_status", expect_status = ["200-299"] },
]
EOF
      ;;
    statsd)
      cat > "$CONF/collectors/statsdapp.toml" <<'EOF'
schema = 1
id = "statsdapp"
name = "StatsD test app"
interval_secs = 5
series_budget = 50

[source]
kind = "statsd"

[metrics.hits_total]
kind = "counter"
expr = "app.hits"
labels = ["route"]

[metrics.hits_per_s]
kind = "rate"
expr = "app.hits"
labels = ["route"]

[metrics.queue]
expr = "app.queue"

[metrics.latency_p90]
unit = "ms"
expr = "app.latency:p90"
EOF
      cat >> "$CONF/agent.toml" <<'EOF'

[collectors.statsd_main]
definition = "statsdapp"
enabled = true
listen = "127.0.0.1:8125"
EOF
      ;;
    logtail)
      mkdir -p /var/log/app
      : > /var/log/app/app.log
      cat > "$CONF/collectors/weblog.toml" <<'EOF'
schema = 1
id = "weblog"
name = "Test web log"
interval_secs = 5
series_budget = 50

[source]
kind = "log_parse"

[metrics.requests]
kind = "counter"
expr = 'status=(?P<status>\d{3})'
labels = ["status"]

[metrics.errors]
kind = "counter"
expr = 'ERROR'

[metrics.last_ms]
unit = "ms"
expr = 'took (?P<value>\d+(\.\d+)?) ms'
EOF
      cat >> "$CONF/agent.toml" <<'EOF'

[collectors.applog]
definition = "weblog"
enabled = true
file = "/var/log/app/app.log"
EOF
      ;;
    snmp)
      umask 077
      printf '%s\n' "${SNMP_COMMUNITY:-e2e-ro}" > "$CONF/snmp.community"
      umask 022
      cat >> "$CONF/agent.toml" <<EOF

[collectors.sw_system]
definition = "snmp_system"
enabled = true
target = "${SNMP_TARGET_IP}"
interval_secs = 15
snmp = { community_file = "$CONF/snmp.community", min_interval_secs = 10 }

[collectors.sw_ifmib]
definition = "snmp_if_mib"
enabled = true
target = "${SNMP_TARGET_IP}"
interval_secs = 15
snmp = { community_file = "$CONF/snmp.community", min_interval_secs = 10 }
EOF
      ;;
  esac
fi

# Background helpers of the personalities. They die with the container (PID 1 is exec'ed below).
case "${PERSONALITY:-plain}" in
  statsd)
    (
      n=0
      while true; do
        n=$((n + 1))
        printf 'app.hits:1|c|#route:/home\napp.hits:2|c|#route:/api\napp.queue:%s|g\napp.latency:%s|ms\n' "$((n % 17))" "$((10 + n % 40))" \
          | nc -u -w1 127.0.0.1 8125 2>/dev/null || true
        sleep 1
      done
    ) &
    ;;
  logtail)
    (
      n=0
      while true; do
        n=$((n + 1))
        st=200; [ $((n % 7)) -eq 0 ] && st=500
        echo "GET /x status=$st took $((5 + n % 30)) ms" >> /var/log/app/app.log
        [ $((n % 5)) -eq 0 ] && echo "ERROR something odd n=$n" >> /var/log/app/app.log
        # a rotation every 60 lines: the file is moved away and a new one is created (logrotate's "create")
        if [ $((n % 60)) -eq 0 ]; then
          mv /var/log/app/app.log /var/log/app/app.log.1
          : > /var/log/app/app.log
          echo "[rotate] app.log rotated at n=$n" >&2
        fi
        sleep 1
      done
    ) &
    ;;
esac

exec vezha-agent run
