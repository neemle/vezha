#!/bin/bash
# after the test sync: the unplanted tree (the final QA tests), the position guard alone on each mid-file module, the config span, the survivors against the final tests
cd /s
: > /out/plants-all4.txt
run() { echo "##### $*" >> /out/plants-all4.txt; python3 /s/plants_j.py "$@" >> /out/plants-all4.txt 2>&1; }
run ZERO
run P1 --only G1T --tests "no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code"
run P2 --only G1C --tests "no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code"
run P3 --only G1R --tests "no_file_of_the_grpc_modes_tree_declares_a_test_module_above_production_code"
run X4C --only C-a2-span
run X2B --only T-a1-sql,C-a1-sql,R-a1-sql,Y-a1-sql --tests "qa_g1j nats_wire"
echo ALLDONE4 >> /out/plants-all4.txt
