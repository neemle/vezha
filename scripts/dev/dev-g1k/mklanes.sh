#!/bin/bash
# adapt the G1j QA lane scripts to this slice (names, tree /fin, target)
mkdir -p /out/lane
for f in lane_b2.sh lane_b3.sh db_j.sh loaded_j.sh fake_j.sh fin_repo.sh fin_repo2.sh pgf.sh; do
  sed -e 's/r8g1jq-np/r8g1k-np/g' -e 's/r8g1jq-pgf/r8g1k-pgf/g' -e 's/r8g1jq-gates/r8g1k/g' -e 's#/target/r8g1jq#/target/r8g1k#g' -e 's#/fin2#/fin#g' -e 's#/t/fin#/fin#g' /wt/scripts/dev/qa-g1j/$f > /out/lane/$f
done
grep -n "r8g1jq\|fin2" /out/lane/* | head
ls /out/lane
