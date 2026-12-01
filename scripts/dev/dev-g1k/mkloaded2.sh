#!/bin/bash
sed -e 's#/fin/#/fin2/#g' -e 's#/out/db.log#/out/db2.log#g' /out/lane/loaded_k.sh > /out/lane/loaded_k2.sh
grep -n "fin\|db2.log" /out/lane/loaded_k2.sh | head
sed -e 's#/fin/#/fin2/#g' -e 's#/out/db.log#/out/db2.log#g' -e 's#/out/loaded.sum#/out/loaded.sum#g' /out/lane/fake_j.sh > /out/lane/fake_k2.sh
grep -n "r8g1k-pgf\|loaded.sum" /out/lane/fake_k2.sh | head -4
