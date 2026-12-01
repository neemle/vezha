#!/bin/bash
cd /wt
: > /out/plants-4.txt
run() { echo "##### $*" >> /out/plants-4.txt; python3 /s/plants_k.py "$@" >> /out/plants-4.txt 2>&1; }
run K15a
run L15a
echo ALLDONE >> /out/plants-4.txt
