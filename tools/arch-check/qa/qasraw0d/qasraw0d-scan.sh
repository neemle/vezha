#!/usr/bin/env bash
# qasraw0d-scan.sh [grep-pattern]: the scan in report mode with every finding, filtered
cd /w || exit 1
/ct/main/release/arch-check --root /w --config ci/arch/architecture.toml --mode report --require-git --verbose 2>&1 | grep -E "${1:-.}"
