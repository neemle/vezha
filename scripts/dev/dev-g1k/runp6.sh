#!/bin/bash
# the logic mutants that survive the plain tier, against the database tier tests that read the runtime state (one batch each)
cd /wt
export VEZHA_TEST_DATABASE_URL=postgres://postgres@r8g1k-pg:5432/postgres VEZHA_TEST_DATABASE_ALLOW_REMOTE=1
: > /out/plants-6.txt
run() { echo "##### $*" >> /out/plants-6.txt; python3 /s/plants_k.py "$@" >> /out/plants-6.txt 2>&1; }
run M1 --db --only N-01
run M1 --db --only N-03
run M1 --db --only N-04
run M2 --db --only N-05
run M2 --db --only N-06
run M2 --db --only N-07
echo ALLDONE >> /out/plants-6.txt
