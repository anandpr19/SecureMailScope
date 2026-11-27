#!/usr/bin/env python3
"""Start the SecureMailScope dashboard. Works on macOS, Windows and Linux.

Installs npm dependencies on first run, then serves the Next.js dev server.

    python scripts/dev_frontend.py [--port 3000] [--backend http://127.0.0.1:8000]
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND = REPO_ROOT / "frontend"


def npm_command(*args: str) -> list[str]:
    """Resolve npm/npx, which are .cmd shims on Windows."""
    name = args[0]
    executable = shutil.which(name) or shutil.which(f"{name}.cmd")
    if executable is None:
        print(
            f"'{name}' was not found on PATH. Install Node.js 20 or newer from "
            "https://nodejs.org and try again.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    return [executable, *args[1:]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 3000)))
    parser.add_argument(
        "--backend", default=os.environ.get("BACKEND_URL", "http://127.0.0.1:8000")
    )
    args = parser.parse_args()

    os.environ["BACKEND_URL"] = args.backend

    if not (FRONTEND / "node_modules").is_dir():
        print("Installing frontend dependencies (first run only)...", flush=True)
        code = subprocess.call(
            npm_command("npm", "install", "--no-audit", "--no-fund"), cwd=FRONTEND
        )
        if code != 0:
            return code

    print(f"\nDashboard http://localhost:{args.port}")
    print(f"Backend   {args.backend}\n")
    return subprocess.call(
        npm_command("npx", "next", "dev", "-p", str(args.port)), cwd=FRONTEND
    )


if __name__ == "__main__":
    raise SystemExit(main())
