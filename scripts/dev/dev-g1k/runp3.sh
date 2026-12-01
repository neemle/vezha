#!/bin/bash
cd /wt
: > /out/plants-3.txt
run() { echo "##### $*" >> /out/plants-3.txt; python3 /s/plants_k.py "$@" >> /out/plants-3.txt 2>&1; }
run K13b
run L13b
run L10 --census
run E1
run E2
echo ALLDONE >> /out/plants-3.txt
