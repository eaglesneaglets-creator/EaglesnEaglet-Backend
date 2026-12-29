#!/bin/sh
set -e

echo "=== Running migrations ==="
python manage.py migrate --noinput

echo "=== Creating admin user ==="
python manage.py create_admin || echo "create_admin skipped (already exists or missing env vars)"

echo "=== Seeding badges ==="
python manage.py seed_badges || echo "seed_badges skipped"

# Share database connections between requests (see settings/production.py).
# Keep the total over all running web servers well below Postgres' own limit (100).
export DB_POOL_MAX="${DB_POOL_MAX:-20}"

# Give memory back after uploads. Without this every request thread keeps its own
# reserve: 40 uploads left the server at 1.5 GB instead of 0.85 GB, and took
# three times longer.
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"

echo "=== Starting Daphne ==="
exec daphne -b 0.0.0.0 -p "${PORT:-8000}" eaglesneagletsbackend.asgi:application
