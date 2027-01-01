"""Release PostgreSQL sessions at completed database work boundaries."""

from django.db import DEFAULT_DB_ALIAS, connections


def release_idle_connection(alias: str = DEFAULT_DB_ALIAS) -> None:
    """Close a thread-local PostgreSQL session only outside transactions."""
    db = connections[alias]
    if (
        db.vendor == "postgresql"
        and db.connection is not None
        and not db.in_atomic_block
        and db.autocommit
    ):
        db.close()
