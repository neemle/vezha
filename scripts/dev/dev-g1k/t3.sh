#!/bin/bash
cd /wt/rust-backend && cargo fmt --all && cargo fmt --all --check; echo "fmt rc=$?"
sed 's#/t/tip/#/wt/#' /wt/scripts/dev/qa-g1j/anchors.py > /tmp/anchors_k.py
python3 /tmp/anchors_k.py 2>&1 | tail -15
