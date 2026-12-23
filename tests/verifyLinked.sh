#!/bin/bash
set -eu
pg=$(docker run --rm -d --cpus 1 --memory 320m --memory-swap 320m --tmpfs /var/lib/postgresql:rw,size=150m -e POSTGRES_PASSWORD=$(openssl rand -hex 20) -p 127.0.0.1::5432 postgres:18-alpine -c shared_buffers=16MB -c max_connections=20)
trap 'docker stop -t 4 "$pg" >/dev/null' EXIT
for i in {1..40};do if docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres -q;then break;fi;sleep 1;done
export LINKED_TEST_DATABASE="postgres://postgres:$(docker exec "$pg" printenv POSTGRES_PASSWORD)@127.0.0.1:$(docker port "$pg" 5432/tcp|cut -d: -f2)/postgres"
bun test tests/linkedAccounts.test.ts
