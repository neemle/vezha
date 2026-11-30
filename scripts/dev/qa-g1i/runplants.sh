#!/bin/bash
# the plant chain of G1i QA: every run restores every file any plant touches (from /t/base2), applies its plants, touches, runs
until [ -f /w/phaseB2.done ]; do sleep 5; done
cd /w
cp /sp/plants_g1i.py /w/plants_g1i.py
rm -f /w/plants.done
for id in X1 X2 X3 X4 X5 X6 X7 X8; do
  python3 /w/plants_g1i.py V --only $id > /w/out-$id.txt 2>&1
done
for id in T1 T2 T3 T4 T5 T6 T7 T8 T9; do
  python3 /w/plants_g1i.py T --only $id > /w/out-$id.txt 2>&1
done
for id in N1 N2 N3 N4 N5 L1 L2; do
  python3 /w/plants_g1i.py AN --only $id > /w/out-$id.txt 2>&1
done
echo done > /w/plants.done
