#!/usr/bin/env bash
set -e

if [ "$#" -gt 0 ]; then
    echo "$(date) Starting $*"
    exec "$@"
fi

mkdir -p "$FARADAY_HOME/.faraday/config" "$FARADAY_HOME/.faraday/storage" "$FARADAY_HOME/.faraday/logs" "$FARADAY_HOME/.faraday/session"
touch "$FARADAY_HOME/.faraday/logs/alembic.log"

if [ ! -f "$FARADAY_HOME/.faraday/config/server.ini" ]; then
    echo "$(date) Creating server.ini"
    cp /docker_server.ini "$FARADAY_HOME/.faraday/config/server.ini"
fi

# Build SQLAlchemy PostgreSQL connection string from DATABASE_URL (Neon/Render) or PGSQL_* vars
export CONN_URI=$(python3 - <<'PY'
import os
url = (os.getenv("DATABASE_URL") or "").strip()
if url:
    if url.startswith("postgres://"):
        url = "postgresql+psycopg2://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]
    print(url)
else:
    user = os.getenv("PGSQL_USER", "")
    passwd = os.getenv("PGSQL_PASSWD", "")
    host = os.getenv("PGSQL_HOST", "")
    dbname = os.getenv("PGSQL_DBNAME", "")
    if user and passwd and host and dbname:
        print(f"postgresql+psycopg2://{user}:{passwd}@{host}/{dbname}")
PY
)

if [ -z "$CONN_URI" ]; then
    echo "$(date) Missing database configuration (set DATABASE_URL or PGSQL_* vars)..."
    exit 1
fi

export AEGIS_DATABASE_URL="${AEGIS_DATABASE_URL:-$CONN_URI}"

python3 - <<'PY'
import os
from configparser import ConfigParser
from pathlib import Path

cfg_path = Path(os.environ["FARADAY_HOME"]) / ".faraday" / "config" / "server.ini"
cp = ConfigParser()
cp.read(cfg_path)
if not cp.has_section("database"):
    cp.add_section("database")
cp.set("database", "connection_string", os.environ["CONN_URI"])
if not cp.has_section("faraday_server"):
    cp.add_section("faraday_server")
if os.getenv("CELERY_ENABLED"):
    cp.set("faraday_server", "celery_enabled", os.environ["CELERY_ENABLED"])
if os.getenv("SECRET_KEY"):
    cp.set("faraday_server", "secret_key", os.environ["SECRET_KEY"])
redis_server = os.getenv("REDIS_SERVER", "").strip()
if redis_server:
    cp.set("faraday_server", "redis_session_storage", redis_server)
with cfg_path.open("w", encoding="utf-8") as fh:
    cp.write(fh)
PY

echo "Waiting for PostgreSQL..."
DB_INITIALIZED=$(python3 - <<'PY'
import os, time
import psycopg2

uri = os.environ["CONN_URI"].replace("postgresql+psycopg2://", "postgresql://", 1)
for attempt in range(30):
    try:
        conn = psycopg2.connect(uri, connect_timeout=5)
        cur = conn.cursor()
        cur.execute("SELECT to_regclass('public.faraday_user')")
        exists = cur.fetchone()[0] is not None
        conn.close()
        print("1" if exists else "0")
        raise SystemExit(0)
    except Exception as exc:
        if attempt == 29:
            raise SystemExit(f"PostgreSQL unreachable: {exc}")
        time.sleep(2)
PY
)

if [ "$DB_INITIALIZED" = "0" ]; then
    echo "$(date) First-time database initialization: creating tables..."
    faraday-manage create-tables
    PASSWORD_PROVIDED=1
    if [ -z "$FARADAY_PASSWORD" ]; then
        PASSWORD_PROVIDED=0
        FARADAY_PASSWORD=$(tr -dc 'A-Za-z0-9!@#%^&*_-' </dev/urandom | head -c 14; echo)
    fi
    echo "$(date) Creating admin superuser..."
    faraday-manage create-superuser --username "${FARADAY_USER:-aegis}" --password "$FARADAY_PASSWORD" --email "${FARADAY_EMAIL:-admin@aegis.local}"
    if [ "$PASSWORD_PROVIDED" = "1" ]; then
        echo "Admin user created -> username: ${FARADAY_USER:-aegis}; password supplied through FARADAY_PASSWORD (redacted)."
    else
        echo "Admin user created -> username: ${FARADAY_USER:-aegis} password: $FARADAY_PASSWORD"
    fi
else
    echo "$(date) Existing PostgreSQL tables detected; skipping create-tables."
fi

APP_HOST="${FQDN:-${RENDER_EXTERNAL_HOSTNAME:-localhost}}"
echo "Updating OpenAPI spec for https://$APP_HOST..."
faraday-manage openapi-swagger --server "https://$APP_HOST" || true

echo "$(date) Running migrations..."
faraday-manage migrate

LISTEN_PORT="${PORT:-5985}"
echo "$(date) Starting AEGIS + Faraday server on 0.0.0.0:$LISTEN_PORT..."
exec faraday-server --bind_address 0.0.0.0 --port "$LISTEN_PORT"
