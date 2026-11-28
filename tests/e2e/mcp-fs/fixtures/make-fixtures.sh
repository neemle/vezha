#!/bin/sh
# The file tree the MCP e2e suite reads through a real agent (VEZHA-25 A7). Runs INSIDE each agent
# container, as root, before the agent starts. POSIX sh only (the agent image may be Alpine).
#
#   E2E_SECRET_CONTENT  the planted secret that goes INTO a file's content
#   E2E_SECRET_NAME     the planted secret that goes INTO a file's NAME
#
# Layout (the suite's cloud root is /srv/mcp; /srv/outside is next to it and is in no root):
#
#   /srv/mcp/data/        plain files: text, UTF-8, empty, big, exactly 256 KiB, binary, the two planted secrets
#   /srv/mcp/empty-dir/   an empty directory
#   /srv/mcp/many/        250 small files (pagination)
#   /srv/mcp/links/       symlinks: out of the root (dir and file), inside the root, dangling
#   /srv/mcp/deny/        names the agent's deny-list refuses, wherever they sit, and an alias of one
#   /srv/mcp/pub/         the only place the NARROW agent's host policy allows
#   /srv/mcp/private/     inside the cloud root, outside the narrow agent's host root
#   /srv/outside/         a file in no root
set -eu

: "${E2E_SECRET_CONTENT:?E2E_SECRET_CONTENT is required}"
: "${E2E_SECRET_NAME:?E2E_SECRET_NAME is required}"

R=/srv/mcp
mkdir -p "$R/data" "$R/empty-dir" "$R/many" "$R/links" "$R/deny/.aws" "$R/pub" "$R/private" /srv/outside

printf 'hello vezha\n' > "$R/data/hello.txt"
# ten 3-byte characters: a chunk of 4 bytes ends inside the second one
printf '\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254\342\202\254' > "$R/data/euro.txt"
: > "$R/data/empty.txt"
# about 600 kB of text, deterministic (the hash is computed by the suite with sha256sum, not from a constant)
i=0
while [ "$i" -lt 12000 ]; do
  printf 'line %06d of the big file: the quick brown fox jumps over the lazy dog\n' "$i"
  i=$((i + 1))
done > "$R/data/big.txt"
head -c 262144 /dev/urandom > "$R/data/exact-256k.bin"
head -c 262145 /dev/urandom > "$R/data/exact-256k-plus1.bin"
head -c 4096 /dev/urandom > "$R/data/binary.bin"
printf 'service=billing\napi_key = %s\n' "$E2E_SECRET_CONTENT" > "$R/data/planted-content.txt"
printf 'a file whose NAME carries the planted secret\n' > "$R/data/note-$E2E_SECRET_NAME.txt"
# a name that is not UTF-8 (a lone 0xFF byte): the listing must skip it, not fail
printf 'raw name\n' > "$R/data/$(printf 'latin-\377.txt')"

i=0
while [ "$i" -lt 250 ]; do
  printf 'file %03d\n' "$i" > "$R/many/f$(printf '%03d' "$i").txt"
  i=$((i + 1))
done

ln -sfn /etc "$R/links/out-dir"
ln -sfn /etc/hostname "$R/links/out-file"
ln -sfn ../data/hello.txt "$R/links/in-file"
ln -sfn /nonexistent/target "$R/links/dangling"

printf 'DB_PASSWORD=not-a-real-password\n' > "$R/deny/.env"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAnotarealkey\n-----END OPENSSH PRIVATE KEY-----\n' > "$R/deny/id_rsa"
printf 'https://user:notreal@example.test\n' > "$R/deny/.git-credentials"
printf '[default]\naws_access_key_id = NOTREAL\n' > "$R/deny/.aws/credentials"
printf 'not a certificate\n' > "$R/deny/server.pem"
printf 'an ordinary note next to the denied files\n' > "$R/deny/notes.txt"
ln -sfn .env "$R/deny/alias-to-env"

printf 'public\n' > "$R/pub/open.txt"
printf 'private\n' > "$R/private/hidden.txt"
printf 'outside every root\n' > /srv/outside/outside.txt
# a HARD link inside the root to a file outside it (the documented residual: a read is by inode)
ln -f /srv/outside/outside.txt "$R/links/hard-out.txt"
# an escape sequence, a zero-width space and a tag character: the text shown is neutralised, the hash is of the raw bytes
printf 'plain \033[31mred\033[0m zero\342\200\213width tag\363\240\201\201 end\n' > "$R/data/ctrl.txt"
