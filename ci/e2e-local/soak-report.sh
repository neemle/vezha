#!/usr/bin/env bash
# Summarise $E2E_STATE_DIR/soak/samples.csv (written by sample.sh) since a time of day (UTC, HH:MM:SS; default 00:00:00):
#   ci/e2e-local/soak-report.sh 02:18:00
# Per container: samples, mean and max CPU %, last and max memory MiB; per database: pg_stat_activity connections;
# NATS: the most slow consumers and connections seen.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
SINCE="${1:-00:00:00}"
CSV="$E2E_STATE_DIR/soak/samples.csv"
[ -s "$CSV" ] || die "no samples: run sample.sh first"
echo "samples: $(wc -l < "$CSV") lines, since $SINCE"
awk -F, -v since="$SINCE" '$1>=since && $2=="stats" {n[$3]++; c[$3]+=$4; if($4>cm[$3])cm[$3]=$4; if($5>mm[$3])mm[$3]=$5; l[$3]=$5}
  END{for(k in n) printf "%-24s samples=%-4d cpu_avg=%-6.1f cpu_max=%-6.1f mem_last=%-8.1f mem_max=%.1f MiB\n",k,n[k],c[k]/n[k],cm[k],l[k],mm[k]}' "$CSV" | sort
awk -F, -v since="$SINCE" '$1>=since && $2=="pg" {n[$3]++; s[$3]+=$4; if($4>mx[$3])mx[$3]=$4; l[$3]=$4}
  END{for(k in n) printf "pg %-16s avg=%.1f max=%d last=%d\n",k,s[k]/n[k],mx[k],l[k]}' "$CSV"
awk -F, -v since="$SINCE" '$1>=since && $2=="nats" {if($4>sc)sc=$4; if($5>cn)cn=$5; if($6>sb)sb=$6} END{print "nats: max slow_consumers=" sc+0 ", max connections=" cn+0 ", max subscriptions=" sb+0}' "$CSV"
