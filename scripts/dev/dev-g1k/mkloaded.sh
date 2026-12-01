#!/bin/bash
# the loaded-rounds script of this slice: the G1j QA's, with the runtime-state-heavy filters added
sed -e 's#^FILTERS=.*#FILTERS="http_characterization_streaming_tests grpc_ingress_tests channel_config tunnel ws_ live_session agent_hub grpc_modes:: registration evict flap config_push nats_relay relay hello enrolment stream_generation bootstrap mint_token client_cert db_outage pool_cooldown"#' /out/lane/loaded_j.sh > /out/lane/loaded_k.sh
grep -n '^FILTERS' /out/lane/loaded_k.sh
grep -n "PINS=" /out/lane/loaded_k.sh | cut -c1-200
