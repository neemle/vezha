#!/bin/bash
# lane B driver (container with no network): the final tree from its archive, touched, a throw-away repository, then lane_b2.sh (plain at slack 0, then the gates)
mkdir -p /t && cd /t && tar xf /s/fin.tar
bash /s/mine/lane/fin_repo.sh /t/fin > /out/finrepo.txt 2>&1
bash /s/mine/lane/lane_b2.sh
