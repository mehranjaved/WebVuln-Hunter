"""Offline SQLite backup/restore utility. Stop the WebVuln Hunter app before restore."""
from __future__ import annotations
import argparse
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


def sqlite_path(url: str) -> Path:
    if not url.startswith('sqlite:///'):
        raise ValueError('This utility currently supports SQLite only; use pg_dump/pg_restore for PostgreSQL.')
    raw = url[len('sqlite:///'):]
    path = Path(raw)
    return path if path.is_absolute() else (Path.cwd() / path).resolve()


def integrity(path: Path) -> None:
    with sqlite3.connect(f'file:{path}?mode=ro', uri=True) as db:
        result = db.execute('PRAGMA integrity_check').fetchone()[0]
        if result != 'ok':
            raise ValueError(f'SQLite integrity check failed: {result}')


def backup(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise FileNotFoundError(source)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.resolve() == source.resolve():
        raise ValueError('Backup destination must differ from the live database')
    with sqlite3.connect(source) as src, sqlite3.connect(destination) as dst:
        src.backup(dst)
    integrity(destination)


def restore(source: Path, destination: Path) -> Path:
    if not source.is_file():
        raise FileNotFoundError(source)
    if source.resolve() == destination.resolve():
        raise ValueError('Restore source must differ from the live database')
    integrity(source)
    safety_copy = None
    if destination.exists():
        stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        safety_copy = destination.with_name(destination.name + f'.pre-restore-{stamp}.bak')
        backup(destination, safety_copy)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = destination.with_name(destination.name + '.restore-tmp')
    if temp.exists(): temp.unlink()
    with sqlite3.connect(source) as src, sqlite3.connect(temp) as dst:
        src.backup(dst)
    integrity(temp)
    os.replace(temp, destination)
    return safety_copy if destination.exists() else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['backup', 'restore'])
    parser.add_argument('file', type=Path, help='Backup file path')
    parser.add_argument('--database-url', default=os.getenv('DATABASE_URL', 'sqlite:///./webvuln_hunter.db'))
    args = parser.parse_args()
    try:
        live = sqlite_path(args.database_url)
        if args.action == 'backup':
            backup(live, args.file.resolve())
            print(f'Backup created and verified: {args.file.resolve()}')
        else:
            safety = restore(args.file.resolve(), live)
            print(f'Restore completed and verified: {live}')
            if safety: print(f'Pre-restore safety backup: {safety}')
        return 0
    except Exception as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    raise SystemExit(main())
