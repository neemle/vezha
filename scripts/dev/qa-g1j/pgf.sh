#!/bin/sh
# inside r8g1jq-pgf (postgres:17-alpine, started --entrypoint sleep): initdb outside the fake clock, then the server under libfaketime +40d
set -e
apk add --no-cache libfaketime > /tmp/apk.log 2>&1
mkdir -p /tmp/pgdata
chown postgres:postgres /tmp/pgdata
su postgres -c "initdb -D /tmp/pgdata --auth=trust" > /tmp/initdb.log 2>&1
echo "host all all 0.0.0.0/0 trust" >> /tmp/pgdata/pg_hba.conf
echo "listen_addresses='*'" >> /tmp/pgdata/postgresql.conf
echo "max_connections=100" >> /tmp/pgdata/postgresql.conf
FT=$(find /usr/lib -name 'libfaketime.so.1' | head -1)
su postgres -c "LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 postgres -D /tmp/pgdata" > /tmp/pg.log 2>&1 &
sleep 6
su postgres -c "LD_PRELOAD=$FT FAKETIME=+40d FAKETIME_DONT_FAKE_MONOTONIC=1 FAKETIME_DISABLE_SHM=1 psql -h 127.0.0.1 -Atc 'select current_date'" > /tmp/cd.txt 2>&1 || true
cat /tmp/cd.txt
