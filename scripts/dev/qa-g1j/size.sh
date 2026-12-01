#!/bin/bash
# size explanation: sections of the two release binaries, stripped copies, symbol and string counts
cd /out
for v in main2 fin; do
  cp vezha-backend-$v sz-$v
  strip -o sz-$v.stripped sz-$v
  echo "== $v: file $(stat -c %s sz-$v) stripped $(stat -c %s sz-$v.stripped) symbols $(nm sz-$v 2>/dev/null | wc -l)"
  size -A sz-$v | grep -E "^\.(text|rodata|data\.rel\.ro|eh_frame|eh_frame_hdr|gcc_except_table|symtab|strtab|debug_[a-z_]*|data|bss|dynsym|dynstr|rela\.dyn|gnu\.hash|got|init_array)\b" | awk '{printf "%s=%s ", $1, $2} END {print ""}'
  readelf -S sz-$v | grep -E "symtab|strtab|debug" | head -3 >/dev/null
  echo "module-path strings 'grpc_modes::' in .rodata: $(strings -a sz-$v | grep -c 'grpc_modes::')"
done
echo "== differences (fin - main2), bytes per section:"
size -A sz-main2 | awk 'NR>2 && $1 ~ /^\./ {print $1, $2}' | sort > s1.txt
size -A sz-fin | awk 'NR>2 && $1 ~ /^\./ {print $1, $2}' | sort > s2.txt
join s1.txt s2.txt | awk '{d=$3-$2; if (d != 0) print $1, $2, $3, d}' | sort -k4 -n -r | head -12
echo "stripped delta: $(( $(stat -c %s sz-fin.stripped) - $(stat -c %s sz-main2.stripped) ))"
echo "file delta: $(( $(stat -c %s sz-fin) - $(stat -c %s sz-main2) ))"
