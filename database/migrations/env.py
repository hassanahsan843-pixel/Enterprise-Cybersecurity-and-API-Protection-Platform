import base64
import os
import tempfile

from alembic import context
from sqlalchemy import create_engine

# TLS to the database, trusting only the lab authority and checking its name.
# libpq reads the authority from a file only.
with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as ca:
    ca.write(base64.b64decode(os.environ["AEGIS_CA_CERT"]))
engine = create_engine(
    os.environ["AEGIS_MIGRATION_URL"], connect_args={"sslmode": "verify-full", "sslrootcert": ca.name}
)
with engine.connect() as connection:
    context.configure(connection=connection, transaction_per_migration=True)
    with context.begin_transaction():
        context.run_migrations()
