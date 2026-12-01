#!/bin/bash
# strip every visibility word the cut inserted (68), then compile rounds that put back exactly the words the compiler names
export CARGO_TARGET_DIR=/target/r8g1kq CARGO_HOME=/cargo-home CARGO_NET_OFFLINE=true
S=rust-backend/crates/vezha-backend/src
mkdir -p /w && cp -a /t/m /w/strip
sed -i "s#sys.path.insert(0, '/w')#sys.path.insert(0, '/s/tools/qa-g1h')#" /s/tools/qa-g1h/strip_words.py 2>/dev/null
cp /s/tools/qa-g1h/strip_words.py /s/mine/strip_words_k.py
sed -i "s#sys.path.insert(0, '/w')#sys.path.insert(0, '/s/tools/qa-g1h')#" /s/mine/strip_words_k.py
python3 /s/mine/strip_words_k.py /t/before/$S /t/m/$S /w/strip/$S item,field,method > /out/strip-all.txt 2>&1
head -1 /out/strip-all.txt
: > /out/strip-rounds.txt
for r in 1 2 3 4 5 6 7 8; do
  find /w/strip/rust-backend -name '*.rs' -exec touch {} +
  cd /w/strip/rust-backend
  cargo check -p vezha-backend --all-targets --locked --offline --message-format=short > /out/strip-r$r.log 2>&1
  rc=$?
  echo "round $r exit=$rc errors=$(grep -c 'error' /out/strip-r$r.log) warnings=$(grep -c 'warning' /out/strip-r$r.log)" >> /out/strip-rounds.txt
  if [ $rc -eq 0 ]; then break; fi
  python3 /s/mine/d8loop_k.py /out/strip-r$r.log >> /out/strip-rounds.txt 2>&1
done
echo done >> /out/strip-rounds.txt
