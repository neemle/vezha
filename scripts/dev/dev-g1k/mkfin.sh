#!/bin/bash
# lay /fin fresh from the archive, make it a throw-away repository, touch every .rs
mkdir -p /fin_x && cd /fin_x && tar xf /out/fin.tar && mv /fin_x/fin /fin
find /fin -name '*.rs' -exec touch {} +
cd /fin
bash /out/lane/fin_repo.sh /fin
