#!/bin/bash
cd /s
: > /out/plants-all.txt
run() { echo "##### $*" >> /out/plants-all.txt; python3 /s/plants_j.py "$@" >> /out/plants-all.txt 2>&1; }
run X1
run X2 --census
run X3 --census
run X4
run X5
run X6
run X7
run E1 --tests "agent_hub_tests tunnel_consumer nats_keyed nats_qa http_characterization_streaming grpc_ingress_tests hub_ ws_ live_session"
run E1
run E2
run M1 --full
run M2 --full
run M3 --full
echo ALLDONE >> /out/plants-all.txt
