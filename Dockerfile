# SPDX-License-Identifier: AGPL-3.0-or-later
# gyard container for Cloud Run or any Docker host.
#
#   ./scripts/sync-web.sh            # copy the slicer bundle into ./web first
#   docker build -t gyard .
#
# The same image runs migrations:  alembic upgrade head
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    GYARD_WEB_DIR=/srv/web

WORKDIR /app

COPY pyproject.toml README.md LICENSE.md ./
COPY gyard ./gyard
RUN pip install .

COPY alembic.ini ./
COPY migrations ./migrations

# Pre-compress the bundle once at build time so new instances serve gzip
# without spending their first requests compressing WASM.
COPY web /srv/web
RUN find /srv/web -type f \( -name '*.wasm' -o -name '*.js' -o -name '*.mjs' -o -name '*.css' \
        -o -name '*.html' -o -name '*.json' -o -name '*.svg' -o -name '*.py' \) \
        -exec gzip -9 -k -n {} \;

RUN useradd --system --uid 10001 gyard
USER gyard

# Cloud Run sets PORT. Its own request timeout applies, so gunicorn's is off.
# Threads let one worker stream several long /api/remote calls at once.
CMD exec gunicorn --bind ":${PORT:-8080}" \
    --workers "${GUNICORN_WORKERS:-2}" --threads "${GUNICORN_THREADS:-8}" \
    --worker-class gthread --timeout 0 --access-logfile - \
    'gyard:create_app()'
