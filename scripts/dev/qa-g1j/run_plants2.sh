#!/bin/bash
# the second pass: reruns of refused / survivor plants against the extended ambient test, the span plants alone, the spacing and level plants
cd /s
: > /out/plants-all2.txt
run() { echo "##### $*" >> /out/plants-all2.txt; python3 /s/plants_j.py "$@" >> /out/plants-all2.txt 2>&1; }
run X7
run X4B --only T-a2-span,C-a2-span,R-a2-span,Y-a2-span
run X6B --only T-a1-unwrap,C-a1-unwrap,R-a1-unwrap,Y-a1-unwrap,C-a2-todo
run X5B --only T-a2-status,C-a2-status,R-a2-status,Y-a2-status
run E3
echo ALLDONE2 >> /out/plants-all2.txt
