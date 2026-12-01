#!/bin/bash
# host side: extract each commit over /t/bis in order and run bisect_one.sh in the container
export MSYS_NO_PATHCONV=1
cd /c/Users/pavel/work/vezha/.claude/worktrees/agent-ac5ddefc61d3011a5
docker exec r8g1jq-w bash -c 'mkdir -p /t/bis; : > /out/bis-summary.log'
for c in f498748c 206a04eb 77b27980 571a7f4f 1357c00f af716598 31088aa6; do
  git archive $c | docker exec -i r8g1jq-w tar -x -C /t/bis
  docker exec r8g1jq-w bash /s/bisect_one.sh $c
done
echo done >> /c/Users/pavel/AppData/Local/Temp/claude/2c2457fd28d076a8/c83bae05-aded-4ba2-8995-a79dbd2234be/scratchpad/r8g1jq/out/bis-host.done
