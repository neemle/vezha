#!/bin/bash
# loaded rounds on the final tree: usage loaded_j.sh PGURL ; the burner is started by the host BEFORE this script
export CARGO_HOME=/cargo-home
export VEZHA_TEST_DATABASE_URL="$1" VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
cd /t/fin/rust-backend
rm -f /out/loaded.done
TB=$(grep -m1 "Running unittests src/main.rs" /out/db.log | sed -E 's/.*\((.*)\)/\1/')
case "$TB" in /*) ;; *) TB=/t/fin/rust-backend/$TB ;; esac
echo "testbin=$TB" > /out/loaded.sum
$TB --list --ignored 2>/dev/null | grep -E 'qa_the_policy_read_costs_the_same_statements' > /out/d2name.txt
cat /out/d2name.txt >> /out/loaded.sum
D2=$(head -1 /out/d2name.txt | sed 's/: test$//')
FILTERS="http_characterization_streaming_tests grpc_ingress_tests channel_config tunnel ws_ live_session agent_hub grpc_modes:: registration evict flap config_push nats_relay relay hello enrolment stream_generation bootstrap mint_token client_cert db_outage pool_cooldown"
SKIPS="--skip real_keycloak --skip real_redis --skip real_nats --skip mail_e2e"
for i in 1 2 3; do
  s=$(date +%s)
  $TB --ignored --test-threads 8 $FILTERS $SKIPS > /out/round-$i.log 2>&1
  echo "round $i rc=$? secs=$(( $(date +%s)-s )) :: $(grep -E '^test result' /out/round-$i.log | tail -1)" >> /out/loaded.sum
done
ok=0; bad=0
for i in $(seq 1 50); do
  if $TB --ignored --exact "$D2" > /out/d2-$i.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
done
echo "D2 isolated x50 under the burner: passed=$ok failed=$bad" >> /out/loaded.sum
PINS="grpc_modes::hub_tunnels::qa_g1i_tunnels_target_tests::qa_the_moved_warnings_of_the_rest_of_the_tunnels_group_have_the_hub_tunnels_target grpc_modes::hub_registration::qa_g1j_registration_target_tests::qa_the_moved_flap_refusal_warning_has_the_hub_registration_target grpc_modes::hub_registration::qa_g1j_registration_target_tests::qa_the_moved_stayed_full_warning_has_the_hub_registration_target grpc_modes::cleanup::qa_g1j_cleanup_target_tests::qa_the_moved_cleanup_guard_warning_has_the_cleanup_target grpc_modes::policy::qa_g1b_target_tests::qa_the_moved_policy_warning_has_the_policy_target_and_a_root_warning_keeps_the_root_target grpc_modes::pool_cooldown_tests::qa_g1k_a_stalled_bounded_step_logs_its_error_line_with_the_runtime_state_target grpc_modes::pool_cooldown_tests::qa_g1k_a_failed_give_back_logs_its_warning_with_the_runtime_state_target grpc_modes::db_outage_tests::the_failure_is_logged_on_the_server grpc_modes::pool_cooldown_tests::an_outage_is_one_error_line_per_window_with_the_count_of_those_held_back grpc_modes::mint_token_tests::qa_g1k_the_token_hash_is_the_sha256_of_the_exact_bytes_presented"
for p in $PINS; do
  ok=0; bad=0
  for i in $(seq 1 20); do
    if $TB --exact "$p" > /out/pin.log 2>&1; then ok=$((ok+1)); else bad=$((bad+1)); fi
  done
  echo "pin $(echo $p | sed 's/.*:://') isolated x20: passed=$ok failed=$bad" >> /out/loaded.sum
done
echo done > /out/loaded.done
