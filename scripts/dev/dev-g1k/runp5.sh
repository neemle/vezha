#!/bin/bash
cd /wt
: > /out/plants-5.txt
run() { echo "##### $*" >> /out/plants-5.txt; python3 /s/plants_k.py "$@" >> /out/plants-5.txt 2>&1; }
until grep -q ALLDONE /out/plants-4.txt 2>/dev/null; do sleep 5; done
run E2 --only S-01
run E2 --only S-02
echo ALLDONE >> /out/plants-5.txt
