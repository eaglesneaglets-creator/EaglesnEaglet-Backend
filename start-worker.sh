#!/bin/sh
set -e

# The worker also runs the scheduler (backups, expiring unpaid orders, settling
# donations, cleanup). Exactly ONE instance may do that: when scaling to more
# workers, set RUN_BEAT=false on the extra ones.
if [ "${RUN_BEAT:-true}" = "true" ]; then
    echo "=== Starting Celery Worker + scheduler ==="
    exec celery -A eaglesneagletsbackend worker --beat --schedule=/tmp/celerybeat-schedule --loglevel=info --concurrency=2
fi

echo "=== Starting Celery Worker ==="
exec celery -A eaglesneagletsbackend worker --loglevel=info --concurrency=2
