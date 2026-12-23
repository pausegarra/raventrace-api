#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
password=$(openssl rand -hex 24)
db=$(docker run --rm -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$password" postgres:17)
trap 'docker stop "$db" >/dev/null' EXIT
port=$(docker port "$db" 5432/tcp | cut -d: -f2)
export DATABASE_URL="postgres://postgres:$password@127.0.0.1:$port/postgres"
for _ in $(seq 1 60)
do
    if docker exec "$db" pg_isready -q -h 127.0.0.1 -U postgres; then
        cargo test --locked "$@"
        exit 0
    fi
    sleep 1
done
echo "Test PostgreSQL failed to start" >&2
exit 1
