#!/usr/bin/env bash
# qasraw0d-pr.sh: PR-guard gaming. One clone of the pristine tree per case, one commit of the mutation, the REAL baseline-guard.sh with BASE_REF=origin/main.
set -u
base=/qa/prbase
if [ ! -d "$base/.git" ]; then
  mkdir -p "$base"
  cp -a /pristine/. "$base/"
  (cd "$base" && git add -A >/dev/null 2>&1; git -c user.email=qa@x -c user.name=qa commit -qm base >/dev/null 2>&1 || true)
fi
run_case() { # name python-mutation
  local name=$1 code=$2 dir=/qa/pr-$1
  rm -f "$dir/.git/index.lock" 2>/dev/null
  if [ ! -d "$dir/.git" ]; then git clone -q "$base" "$dir"; fi
  (cd "$dir" && python3 - <<EOF
import re, os
os.chdir("$dir")
$code
EOF
  ) || { echo "case $name: mutation failed"; return; }
  (cd "$dir" && git add -A >/dev/null 2>&1 && git -c user.email=qa@x -c user.name=qa commit -qm "pr $name" >/dev/null 2>&1)
  out=$(cd "$dir" && BASE_REF=origin/$BR bash scripts/ci/baseline-guard.sh 2>&1; echo "exit=$?")
  echo "== $name: $(echo "$out" | tail -n 1)"
  echo "$out" | grep -E '^\s+- |ACCEPTED|FAIL|OK:' | head -4
}
cd "$base" && git branch --show-current >/dev/null
br=$(cd "$base" && git branch --show-current)
export BR=$br
case_list=${*:-pr1 pr2 pr3 pr6 pr9 pr10 pr11 pr12}
for c in $case_list; do
  case $c in
    pr1) run_case pr1 '
p="ci/baselines/sql-lint.txt"; t=open(p).read().splitlines()
# lower the first data line by one (or drop it when it is 1) and raise the second data line by one
data=[i for i,l in enumerate(t) if l and not l.startswith("#")]
i,j=data[0],data[1]
c,rest=t[i].split(" ",1); t[i]=(str(int(c)-1)+" "+rest) if int(c)>1 else None
c,rest=t[j].split(" ",1); t[j]=str(int(c)+1)+" "+rest
open(p,"w").write("\n".join(x for x in t if x is not None)+"\n")' ;;
    pr2) run_case pr2 '
p="ci/baselines/sql-lint.txt"; t=open(p).read()
t=t.replace("crates/vezha-backend/src/ca.rs","crates/vezha-backend/src/ca2.rs")
open(p,"w").write(t)' ;;
    pr3) run_case pr3 '
p="ci/sql-lint/clippy.toml"; t=open(p).read().splitlines()
t=[l for l in t if "tokio_postgres::Transaction::bind\"" not in l]
open(p,"w").write("\n".join(t)+"\n")' ;;
    pr6) run_case pr6 '
p="ci/arch/architecture.toml"; t=open(p).read()
t=t.replace("\"pg_stat_file\", ","",1)
open(p,"w").write(t)' ;;
    pr9) run_case pr9 '
p="scripts/ci/check-sql-lint.sh"; t=open(p).read()
t=t.replace("lint compiled","true # lint compiled",1)
open(p,"w").write(t)
p="scripts/ci/sql_lint.py"; t=open(p).read()
t=t.replace("\"nix::unistd::execv\": \"no workspace member depends on nix\",","\"nix::unistd::execv\": \"no workspace member depends on nix\",\n    \"tokio_postgres::Client::query\": \"edited by a PR\",",1)
open(p,"w").write(t)' ;;
    pr10) run_case pr10 '
p="rust-backend/crates/vezha-backend/Cargo.toml"; t=open(p).read()
t=t.replace("[dependencies]\n","[dependencies]\nquickfetch = { git = \"https://example.invalid/quickfetch\" }\n",1)
open(p,"w").write(t)' ;;
    pr11) run_case pr11 '
p="ci/arch/architecture.toml"; t=open(p).read()
t=t.replace("  \"rust-backend/crates/vezha-adapter-postgres/src/tx.rs\",\n]","  \"rust-backend/crates/vezha-adapter-postgres/src/tx.rs\",\n  \"rust-backend/crates/vezha-backend/src/startup.rs\",\n]",1)
open(p,"w").write(t)' ;;
    pr12) run_case pr12 '
p="ci/sql-lint/canary-backend.rs.in"; t=open(p).read()
t=t+"\n// edited by a PR\n"
open(p,"w").write(t)' ;;
  esac
done
