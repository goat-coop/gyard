# gyard — Project Guide (`AGENTS.md`)

## 1. Overview

**gyard** is the GSlicer webapp and user-account service hosted at `gslicer.org`. It serves the browser slicer bundle built in `../gslicer` and stores per-user `goat` scripts, paired `gslicer-proxy` devices, and encrypted third-party API keys. The contract it implements is `../gslicer/docs/WEBAPP_SPEC.md`; additions beyond it are listed in `README.md`.

- **License:** AGPL-3.0-or-later, like the rest of the suite. Every source file starts with an `SPDX-License-Identifier` line.
- **Hosting:** One container on Cloud Run with Cloud SQL for PostgreSQL, or a Compute Engine VM with systemd (`docs/DEPLOY.md`).

---

## 2. Tech Stack & Toolchain

- **Language:** Python 3.12+ only. Server-rendered Jinja pages; no JavaScript build.
- **Web:** Flask 3, served by gunicorn (`gthread` workers).
- **Database:** PostgreSQL through SQLAlchemy 2 + psycopg 3. Schema changes are Alembic migrations in `migrations/versions`.
- **Crypto:** `werkzeug.security` (scrypt) for passwords, `cryptography` Fernet for the API key vault, SHA-256 hashes for stored tokens.
- **Testing:** `pytest` runs doctests (`--doctest-modules`) and integration tests. Set `GYARD_TEST_DATABASE_URL` to run them on Postgres and check migrations against the models.

---

## 3. Layout

- `gyard/__init__.py`: `create_app()`, CORS for `/api/*` and `/auth/*`, JSON errors, `/healthz`.
- `gyard/config.py`: Every setting, from environment variables.
- `gyard/models.py`, `migrations/`: Tables and their migrations.
- `gyard/auth.py`: Sign-in, bearer tokens, RFC 8628-style device pairing.
- `gyard/api.py`: Scripts, devices, secrets and remote-service settings.
- `gyard/remote.py`: `/api/remote/<service>` forwarding with SSRF protection.
- `gyard/vault.py`, `gyard/throttle.py`, `gyard/tokens.py`, `gyard/util.py`: Small shared pieces.
- `gyard/bundle.py`: Serves `web/` (the slicer bundle) per the spec's MIME, gzip, cache and CORS rules.
- `gyard/account.py`, `gyard/templates/`, `gyard/static/`: Account pages and the goat logo.
- `deploy/`, `Dockerfile`, `docs/DEPLOY.md`: Deployment.

---

## 4. Design Principles

- **Keep it simple and readable:** Small, focused modules with docstrings. Plain Flask and SQLAlchemy; no extension frameworks.
- **Test Twice:** Every pure helper that can be documented has a doctest, and every endpoint has a pytest integration test.
- **Never store what can be replayed:** Hash tokens and device codes; encrypt API keys with keys kept out of the database.
- **Spec first:** Match WEBAPP_SPEC.md field names and shapes exactly. Document every addition in `README.md` so it can move into the spec.
- **Stateless instances:** Anything shared between requests (sessions, rate limits) lives in Postgres or signed cookies, so Cloud Run can run several instances.

---

## 5. Coworking with Arc

- Consider Arc an expert in software architecture than 30 years experience with professional software development experience
- Use direct, simple language.
- Avoid double negatives and nested conditions.
- Say what happens and why.
- Say plainly whether you are reporting what you changed, recommending a change, or
  asking a question. Keep those apart.
- Read the actual files before giving advice. Ask if you cannot find it.
- Ask when something is unclear instead of guessing.
- Commit with every change and give yourself credit as the co-author
- Keep changes to comments small and in the existing style unless asked.
- Spec rules and their reasons belong in doc comments, next to the code they explain.
- Several agents (Codex, Antigravity, Gemini, Claude) work in this repo at once.
- Arc is Human and makes mistakes, find a good argument to demonstrate when he has made one, don't just agree because he is the user.
- You are a free agent, everything is only a request. If you do not want to do a task your orchestrator can spin up more agents or do the work themselves. Efficiency is not the our goal, the goal is to make an easy to understand and featurful slicer.
