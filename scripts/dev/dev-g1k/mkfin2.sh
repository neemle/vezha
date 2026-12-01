#!/bin/bash
# lay /fin2 (the final code tip) fresh from the archive, make it a throw-away repository, touch every .rs, derive the lane script
mkdir -p /fin2_x && cd /fin2_x && tar xf /out/fin2.tar && mv /fin2_x/fin2 /fin2
find /fin2 -name '*.rs' -exec touch {} +
bash /out/lane/fin_repo.sh /fin2
sed -e 's#^cd /fin$#cd /fin2#' -e 's#laneb2.txt#laneb2f.txt#; s#/out/b2-#/out/b2f-#' /out/lane/lane_b2.sh > /out/lane/lane_b2f.sh
grep -n "^cd /fin2\|laneb2f" /out/lane/lane_b2f.sh | head -3
