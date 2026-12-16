"""Direct launcher for AEGIS Standalone Server from inside the faraday/ directory."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from faraday.server.aegis.__main__ import serve  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description='Run AEGIS Standalone Vulnerability Management Server')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5986)
    parser.add_argument('--db', default=None)
    args = parser.parse_args()
    serve(host=args.host, port=args.port, db_path=args.db)


if __name__ == '__main__':
    main()
