#!/bin/bash
cd /wt
: > /out/plants-1.txt
run() { echo "##### $*" >> /out/plants-1.txt; python3 /s/plants_k.py "$@" >> /out/plants-1.txt 2>&1; }
run K1
run K2 --census
run K3 --census
run K4
run K5
run K6
run K7
run K8
run K8b
run K9
run K10
run K10b
run K11
run K12
run K13
run K14
run K14b
run K15
run K15b
run K16
echo ALLDONE >> /out/plants-1.txt
