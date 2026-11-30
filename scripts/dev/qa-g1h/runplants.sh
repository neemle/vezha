#!/bin/bash
# the plant chain: every batch restores every file any plant touches, applies its plants, runs its tests
cd /w
python3 /job/plants.py FIX0 --tests "qa_the_one_name qa_the_position" > /w/out-FIX0.txt 2>&1
python3 /job/plants.py WA > /w/out-WA.txt 2>&1
python3 /job/plants.py WB > /w/out-WB.txt 2>&1
python3 /job/plants.py WC > /w/out-WC.txt 2>&1
python3 /job/plants.py T > /w/out-T.txt 2>&1
python3 /job/plants.py AN > /w/out-AN.txt 2>&1
python3 /job/plants.py A --exclude Q07 --full > /w/out-A.txt 2>&1
for id in Q01 Q02 Q03 Q04 Q05 Q06 Q08 Q09 Q10 Q11 Q12 Q13 Q14 Q15; do
  python3 /job/plants.py A --only $id --census > /w/out-census-$id.txt 2>&1
done
python3 /job/plants.py A --only Q07 --tests "qa_g1h" > /w/out-L.txt 2>&1
echo done > /w/out-done.txt
