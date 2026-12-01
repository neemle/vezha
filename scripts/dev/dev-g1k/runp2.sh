#!/bin/bash
cd /wt
: > /out/plants-2.txt
run() { echo "##### $*" >> /out/plants-2.txt; python3 /s/plants_k.py "$@" >> /out/plants-2.txt 2>&1; }
run K2b --census
run L1
run L2 --census
run L3 --census
run L4
run L5
run L6
run L7
run L8
run L8b
run L9
run L10 --census
run L11
run L11b
run L12
run L13
run L14
run L14b
run L15
run L15b
run E1
run E2
run E3
run M1 --full
run M2 --full
echo ALLDONE >> /out/plants-2.txt
