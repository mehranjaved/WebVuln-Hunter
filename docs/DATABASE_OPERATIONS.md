# Database Operations (v0.8.0)

## SQLite backup

Stop is not required for backup: the utility uses SQLite's online backup API, so it can make a consistent snapshot while the app is running.

```bash
# Default DATABASE_URL=sqlite:///./webvuln_hunter.db
python tools/db_maintenance.py backup backups/webvuln-hunter-$(date +%F).db

# Or specify another SQLite database
DATABASE_URL=sqlite:////srv/webvuln/data.db python tools/db_maintenance.py backup /srv/backups/data.db
```

The destination is checked with `PRAGMA integrity_check`. Keep backups encrypted and access-controlled; they contain user accounts, findings, audit history, and assessment evidence.

## SQLite restore

**Stop the WebVuln Hunter process before restoring.** Restore checks the source integrity, writes a verified pre-restore safety backup when the live database exists, restores to a temporary file, verifies it, and atomically replaces the configured database file.

```bash
python tools/db_maintenance.py restore backups/webvuln-hunter-2026-11-26.db
```

The generated `*.pre-restore-<UTC timestamp>.bak` file is retained beside the live database. Store it securely and remove it only after confirming the restored application works. Never restore an untrusted database file.

## PostgreSQL configuration

Install dependencies with `pip install -r requirements.txt`, then configure:

```dotenv
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME
```

The application engine and Alembic migration environment normalize `postgres://` and `postgresql://` URLs to the psycopg 3 dialect. Use a dedicated database role with only the permissions required by the application and migrations. Require TLS for remote database connections and keep credentials out of source control.

**Verification boundary:** PostgreSQL driver and URL configuration are included, but a live PostgreSQL service was not available for this release's test run. SQLite is the only database backend exercised by the automated suite. Do not treat PostgreSQL as production-validated until CI/integration tests run migrations, CRUD, foreign-key behavior, and transaction paths against a real server.

For PostgreSQL backup and restore, use the native tools:

```bash
pg_dump --format=custom --file=webvuln.dump "$DATABASE_URL"
pg_restore --dbname="$DATABASE_URL" --clean --if-exists webvuln.dump
```

Review the restore target carefully before using `--clean`; it drops existing objects in the target database. The bundled SQLite utility intentionally refuses PostgreSQL URLs.
