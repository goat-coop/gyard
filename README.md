<p align="center"><img src="gyard/static/goat.svg" alt="GSlicer goat" width="120"></p>

# gyard

gyard is the GSlicer webapp and account service. It serves the browser
slicer (`gslicer.wasm` + `micropython.wasm`) and stores each user's `goat`
scripts, saved printers and proxies, and third-party API keys, so the same
workspace follows them to any phone, desktop browser or `gslicer-proxy`.

It implements the contract in gslicer's
[`docs/WEBAPP_SPEC.md`](https://github.com/goat-coop/gslicer/blob/main/docs/WEBAPP_SPEC.md).
It is written in Python (Flask, SQLAlchemy) on PostgreSQL, ready for
Cloud Run + Cloud SQL ([docs/DEPLOY.md](docs/DEPLOY.md)).

gyard is free software under the GNU Affero General Public License v3 or
later ([LICENSE.md](LICENSE.md)), like the rest of the GSlicer suite. Every
page links to `/source` so users of a hosted copy can get its source, as
AGPL section 13 requires. If you run a modified copy, set
`GYARD_SOURCE_URL` to where your changes are published.

## Run it locally

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"

createdb gyard
export GYARD_DEV=1 DATABASE_URL=postgresql:///gyard
export GYARD_VAULT_KEYS="$(.venv/bin/python -c 'from gyard.vault import generate_key; print(generate_key())')"
.venv/bin/alembic upgrade head

./scripts/sync-web.sh          # optional: copy ../gslicer/target/web into ./web
.venv/bin/flask --app gyard run
```

Open <http://127.0.0.1:5000/account/register> to create an account.
`GYARD_DEV=1` allows a generated session key, non-HTTPS cookies, and remote
services on `http://` and private addresses. Never set it in production.

## Tests

Tests have two layers, like the rest of the suite: doctests on the small
helpers and pytest integration tests through the HTTP API.

```sh
.venv/bin/pytest                                     # in-memory SQLite
GYARD_TEST_DATABASE_URL=postgresql:///gyard_test .venv/bin/pytest
```

With `GYARD_TEST_DATABASE_URL` the schema comes from the Alembic migrations
and a test checks that they match `gyard/models.py`. That database is wiped.

## Layout

| Path | Purpose |
| :--- | :--- |
| `gyard/__init__.py` | App factory, CORS for the bearer APIs, JSON errors, `/healthz` |
| `gyard/config.py` | Every setting, read from environment variables |
| `gyard/models.py` | Tables; changed only together with a migration in `migrations/versions` |
| `gyard/auth.py` | `/auth/*`: sign-in, bearer tokens, short-code device pairing |
| `gyard/api.py` | `/api/scripts`, `/api/devices`, `/api/secrets`, `/api/services` |
| `gyard/remote.py` | `/api/remote/<service>` forwarding with server-side keys |
| `gyard/vault.py` | Fernet encryption for stored API keys |
| `gyard/bundle.py` | Static slicer bundle: MIME types, gzip, ETag, CORS |
| `gyard/account.py` | HTML pages: sign in, register, `/pair`, revoke access |
| `deploy/`, `Dockerfile` | Cloud Run image, VM systemd unit, environment template |

## HTTP API

All of WEBAPP_SPEC.md is implemented. `/api/*` and `/auth/*` take
`Authorization: Bearer <token>` and allow any origin, because bearer tokens
are never sent automatically the way cookies are. Errors are
`{"error": "<code>", "message": "..."}`.

### Additions to the spec

These fill gaps the spec leaves open. They should be added to
WEBAPP_SPEC.md if the slicer starts using them.

- `POST /auth/register` `{email, handle, password}` → same reply as login.
  `GYARD_OPEN_REGISTRATION=0` turns it off.
- `POST /auth/login` also accepts the handle in `email`, an optional
  `label`, and returns `expires_at`.
- `GET /auth/tokens`, `DELETE /auth/tokens/:id`: list and revoke signed-in
  browsers and paired devices.
- `POST /auth/device-pair` also returns `interval`, `verification_uri` and
  `verification_uri_complete` (`/pair?code=GOAT-4821`, good for a QR code
  on a proxy's display). `/auth/device-token` answers `400` with the
  RFC 8628 errors `authorization_pending`, `slow_down`, `expired_token` and
  `invalid_grant`.
- `GET /api/devices/:id` reads one saved device.
- `GET/PUT/DELETE /api/services/:name` `{url, secret, auth_header, auth_scheme}`.
  The spec says `/api/remote/:service` uses "the user's configured URL and
  secret" but gives no way to configure them; this is that way. A secret is
  attached only if its `allowed_services` lists the service.
- `GET /healthz`, `GET /source`, and the HTML pages under `/account/` and `/pair`.

### Choices worth knowing

- Bearer tokens and device codes are stored only as SHA-256 hashes.
- Remote forwarding only reaches public addresses over HTTPS, connects to the
  address it checked (no DNS rebinding), and never follows redirects, so a
  user cannot aim it at the Cloud metadata server or the VPC.
- Static assets are gzip-encoded only. Brotli would need a compiled extension.
- Sign-in, pairing-code guesses and anonymous pairing are rate limited in
  Postgres, so limits hold across Cloud Run instances.
