#!/usr/bin/env python3
"""Start the SecureMailScope API locally. Works on macOS, Windows and Linux.

Applies safe local defaults (SQLite, in-process jobs), runs any pending
database migrations, then serves the API. Nothing else needs to be installed.

    python scripts/dev_backend.py [--port 8000] [--host 127.0.0.1] [--reload]

Any SMS_* variable already set in the environment is left untouched, so this
also works against PostgreSQL and Redis.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND = REPO_ROOT / "backend"


def apply_defaults() -> None:
    """Fill in local defaults without overriding anything already configured."""
    var = REPO_ROOT / "var"
    defaults = {
        "SMS_DATABASE_URL": f"sqlite+pysqlite:///{(var / 'securemailscope.db').as_posix()}",
        "SMS_JOB_BACKEND": "inline",
        "SMS_STORAGE_DIR": str(var / "captures"),
        "SMS_REPORT_DIR": str(var / "reports"),
        "SMS_RULES_DIR": str(REPO_ROOT / "rules"),
    }
    for key, value in defaults.items():
        os.environ.setdefault(key, value)


def run(command: list[str]) -> int:
    print(f"$ {' '.join(command)}", flush=True)
    return subprocess.call(command, cwd=BACKEND)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true", help="restart on code changes")
    parser.add_argument("--skip-migrate", action="store_true")
    args = parser.parse_args()

    apply_defaults()
    python = sys.executable

    if not args.skip_migrate:
        code = run([python, "-m", "alembic", "upgrade", "head"])
        if code != 0:
            print("\nMigration failed. The API was not started.", file=sys.stderr)
            return code

    print(f"\nAPI      http://{args.host}:{args.port}")
    print(f"Docs     http://{args.host}:{args.port}/docs")
    print(f"Database {os.environ['SMS_DATABASE_URL']}")
    print(f"Jobs     {os.environ['SMS_JOB_BACKEND']}\n")

    command = [python, "-m", "uvicorn", "app.main:app", "--host", args.host,
               "--port", str(args.port)]
    if args.reload:
        command.append("--reload")
    return run(command)


if __name__ == "__main__":
    raise SystemExit(main())
