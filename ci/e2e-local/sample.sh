#!/usr/bin/env bash
# Resource sampler for a soak: every INTERVAL seconds (default 30) append one block to
# $E2E_STATE_DIR/soak/samples.csv and print nothing. Columns:
#   ts,kind,name,a,b,c
#   stats,<container>,cpu_pct,mem_mib,         one row per e2e-* container
#   pg,<db>,connections,,                       pg_stat_activity of the business and the metrics database
#   nats,slow_consumers,connections,subs,       NATS monitoring (varz)
# Stop it with Ctrl-C / kill; it only reads.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
INTERVAL="${1:-30}"
OUT="$E2E_STATE_DIR/soak"; mkdir -p "$OUT"
CSV="$OUT/samples.csv"
[ -s "$CSV" ] || echo "ts,kind,name,a,b,c" > "$CSV"

mib() { awk -v v="$1" 'BEGIN{ if (v ~ /GiB$/) {sub(/GiB/,"",v); printf "%.1f", v*1024} else if (v ~ /MiB$/) {sub(/MiB/,"",v); printf "%.1f", v} else if (v ~ /KiB$/) {sub(/KiB/,"",v); printf "%.2f", v/1024} else {printf "0"} }'; }

while true; do
  ts="$(date +%H:%M:%S)"
  docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' 2>/dev/null | grep '^e2e-' | while read -r name cpu mem _; do
    echo "$ts,stats,$name,${cpu%\%},$(mib "$mem")," >> "$CSV"
  done
  for db in vezha:e2e-postgres vezha_metrics:e2e-timescaledb; do
    n="$(docker exec "${db#*:}" psql -U vezha -d "${db%%:*}" -tAc "select count(*) from pg_stat_activity where datname='${db%%:*}'" 2>/dev/null | tr -d '[:space:]')"
    echo "$ts,pg,${db%%:*},${n:-?},," >> "$CSV"
  done
  v="$(docker exec e2e-nats wget -qO- http://localhost:8222/varz 2>/dev/null)"
  sc="$(echo "$v" | grep -o '"slow_consumers": *[0-9]*' | grep -o '[0-9]*$' | head -1)"
  cn="$(echo "$v" | grep -o '"connections": *[0-9]*' | grep -o '[0-9]*$' | head -1)"
  sb="$(echo "$v" | grep -o '"subscriptions": *[0-9]*' | grep -o '[0-9]*$' | head -1)"
  echo "$ts,nats,varz,${sc:-?},${cn:-?},${sb:-?}" >> "$CSV"
  sleep "$INTERVAL"
done
