"""Database connection helpers."""
from django.db import connection


def release_shared_connection() -> None:
    """Give this request's database connection back before a slow outside call.

    With DB_POOL_MAX set, all requests share a few connections. A request that
    kept one while a file uploads or a payment provider answers would make the
    others wait for nothing. Django takes a new one at the next query. Does
    nothing without a pool, or inside a transaction (which needs its connection).
    """
    if connection.settings_dict.get("OPTIONS", {}).get("pool") and not connection.in_atomic_block:
        connection.close()
