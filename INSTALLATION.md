# Installation

## Requirements
- Python 3.11 or newer
- pip and venv
- Network access only for installing Python dependencies

## Kali Linux / Ubuntu
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
cd WebVuln-Hunter
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```
Edit `.env`. For bash, load it with `set -a; source .env; set +a`. Start with `uvicorn app.main:app --host 127.0.0.1 --port 8000`.

## Windows PowerShell
```powershell
py -3 -m venv .venv
.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```
Edit `.env`, set variables in the current PowerShell session (or use an environment loader), then run `uvicorn app.main:app --host 127.0.0.1 --port 8000`.

## Database
SQLite is created automatically on first startup. SQLite is the tested default. PostgreSQL can be configured with `DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME`; psycopg 3 is included in the requirements, but live PostgreSQL integration has not been tested in this release. Back up before upgrades. For SQLite backup/restore commands, see `docs/DATABASE_OPERATIONS.md`.

## Troubleshooting
- `Address already in use`: select another port with `--port 8010`.
- Login fails: verify `ADMIN_USERNAME` and `ADMIN_PASSWORD` were present on first database initialization; changing env values does not reset an existing user password.
- Target rejected in lab mode: use `127.0.0.1`, `::1`, or `localhost`; do not use a LAN/public address.
- TLS errors: assessment uses certificate verification and will fail closed on invalid certificates.


Database migrations are applied automatically during application startup. To apply them manually, run `alembic upgrade head` from the project root after activating the virtual environment. Back up the SQLite database before upgrading an existing installation.


Generate secrets before first startup:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
````

Place the generated value in `SECRET_KEY` in `.env`, and set a unique `ADMIN_PASSWORD` of at least 12 characters. The application refuses to start when these values are missing.
