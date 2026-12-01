#!/bin/bash
cd /s
: > /out/plants-all3.txt
run() { echo "##### $*" >> /out/plants-all3.txt; python3 /s/plants_j.py "$@" >> /out/plants-all3.txt 2>&1; }
run ZERO
run G1
run G2
run X4C --only C-a2-span
echo ALLDONE3 >> /out/plants-all3.txt
