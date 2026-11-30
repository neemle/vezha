#!/bin/bash
# loaded rounds on the final tree: usage loaded.sh PGURL ; the burner is started by the host BEFORE this script
export CARGO_TARGET_DIR=/target/r8g1iq CARGO_HOME=/cargo-home
export VEZHA_TEST_DATABASE_URL="$1" VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
cd /fin/rust-backend
rm -f /w/loaded.done
TB=$(grep -m1 "Running unittests src/main.rs" /w/db.log | awk -F'[()]' '{print $2}')
echo "testbin=$TB" > /w/loaded.sum
$TB --list --ignored 2>/dev/null | grep -E 'qa_the_policy_read_costs_the_same_statements' > /w/d2name.txt
cat /w/d2name.txt >> /w/loaded.sum
D2=$(head -1 /w/d2name.txt | sed 's/: test$//')
PIN=grpc_modes::hub_tunnels::qa_g1i_tunnels_target_tests::qa_the_moved_stalled_tunnel_warning_has_the_hub_tunnels_target
FILTERS="http_characterization_streaming_tests grpc_ingress_tests channel_config tunnel ws_ live_session agent_hub grpc_modes::"
SKIPS="--skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e"
for i in 1 2 3; do
  s=$(date +%s)
  $TB --ignored --test-threads 8 $FILTERS $SKIPS > /w/round-$i.log 2>&1
  echo "round $i rc=$? secs=$(( $(date +%s)-s )) :: $(grep -E '^test result' /w/round-$i.log | tail -1)" >> /w/loaded.sum
done
ok=0; bad=0
for i in $(seq 1 20); do
  if $TB --ignored --exact "$D2" > /w/d2-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "D2 isolated x20: passed=$ok failed=$bad" >> /w/loaded.sum
ok=0; bad=0
for i in $(seq 1 20); do
  if $TB --exact "$PIN" > /w/pin-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "pin isolated x20: passed=$ok failed=$bad" >> /w/loaded.sum
echo done > /w/loaded.done
