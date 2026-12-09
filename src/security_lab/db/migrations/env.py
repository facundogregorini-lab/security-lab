from __future__ import annotations

from alembic import context

from security_lab.db import models  # noqa: F401  (registra las tablas)
from security_lab.db.base import Base

connection = context.config.attributes.get("connection")
if connection is None:  # pragma: no cover
    raise RuntimeError("Las migraciones se ejecutan con security_lab.db.session.run_migrations")

context.configure(
    connection=connection,
    target_metadata=Base.metadata,
    render_as_batch=True,
)
with context.begin_transaction():
    context.run_migrations()
