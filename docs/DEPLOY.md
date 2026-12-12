# Deploying gyard on Google Cloud

gyard is one container plus one Postgres database. Two layouts are described:

- **Cloud Run + Cloud SQL** (recommended): no servers to patch, scales to
  zero, TLS and HTTP/2 handled by Google.
- **Compute Engine VM**: one long-lived machine with systemd, for when you
  want everything on a single instance.

Both read the same environment variables, listed in
[`deploy/gyard.env.example`](../deploy/gyard.env.example).

## Before either: build the slicer bundle

```sh
(cd ../gslicer && ./scripts/build-web.sh)
./scripts/sync-web.sh        # copies gslicer/target/web into ./web
```

`web/` is not committed. The image or VM serves whatever is in it.

## Cloud Run + Cloud SQL

```sh
PROJECT=your-project
REGION=us-central1
INSTANCE=gyard-db
gcloud config set project "$PROJECT"
gcloud services enable run.googleapis.com sqladmin.googleapis.com \
    secretmanager.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com
```

### 1. Database

```sh
gcloud sql instances create "$INSTANCE" --database-version=POSTGRES_17 \
    --edition=enterprise --tier=db-custom-1-3840 --region="$REGION"
gcloud sql databases create gyard --instance="$INSTANCE"
DB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
gcloud sql users create gyard --instance="$INSTANCE" --password="$DB_PASSWORD"
```

Each instance holds up to 2 workers × 10 pooled connections. The
`db-custom-1-3840` tier allows 100 connections, so keep
`--max-instances` at 4 or below, or raise the tier.

### 2. Secrets

Secret Manager holds the three values that must never be in the image or
in plain environment settings:

```sh
python3 -c 'import secrets; print(secrets.token_urlsafe(48), end="")' \
    | gcloud secrets create gyard-secret-key --data-file=-
.venv/bin/python -c 'from gyard.vault import generate_key; print(generate_key(), end="")' \
    | gcloud secrets create gyard-vault-keys --data-file=-
printf %s "postgresql://gyard:${DB_PASSWORD}@/gyard?host=/cloudsql/${PROJECT}:${REGION}:${INSTANCE}" \
    | gcloud secrets create gyard-database-url --data-file=-
```

Back up `gyard-vault-keys` separately. Without it, stored API keys cannot be
decrypted.

### 3. Service account

```sh
gcloud iam service-accounts create gyard-run
SA="gyard-run@${PROJECT}.iam.gserviceaccount.com"
gcloud projects add-iam-policy-binding "$PROJECT" \
    --member="serviceAccount:$SA" --role=roles/cloudsql.client
for s in gyard-secret-key gyard-vault-keys gyard-database-url; do
    gcloud secrets add-iam-policy-binding "$s" \
        --member="serviceAccount:$SA" --role=roles/secretmanager.secretAccessor
done
```

### 4. Build the image

```sh
gcloud artifacts repositories create gyard --repository-format=docker --location="$REGION"
IMAGE="${REGION}-docker.pkg.dev/${PROJECT}/gyard/gyard:$(git rev-parse --short HEAD)"
gcloud builds submit --tag "$IMAGE" .
```

`.gcloudignore` makes sure `web/` is uploaded even though git ignores it.

### 5. Migrate

Migrations run as a Cloud Run job from the same image, before the new
version serves traffic:

```sh
gcloud run jobs create gyard-migrate --image="$IMAGE" --region="$REGION" \
    --service-account="$SA" --set-cloudsql-instances="${PROJECT}:${REGION}:${INSTANCE}" \
    --set-secrets=DATABASE_URL=gyard-database-url:latest \
    --command=alembic --args=upgrade,head
gcloud run jobs execute gyard-migrate --region="$REGION" --wait
```

On later releases: `gcloud run jobs update gyard-migrate --image="$IMAGE"`,
then execute it again.

### 6. Deploy

```sh
gcloud run deploy gyard --image="$IMAGE" --region="$REGION" \
    --service-account="$SA" --add-cloudsql-instances="${PROJECT}:${REGION}:${INSTANCE}" \
    --set-secrets=DATABASE_URL=gyard-database-url:latest,GYARD_SECRET_KEY=gyard-secret-key:latest,GYARD_VAULT_KEYS=gyard-vault-keys:latest \
    --set-env-vars=GYARD_PUBLIC_URL=https://gslicer.org \
    --concurrency=16 --max-instances=4 --timeout=300 --allow-unauthenticated
```

- `--concurrency=16` matches 2 gunicorn workers × 8 threads.
- `--timeout=300` leaves room for slow `/api/remote/*` calls; gyard itself
  stops waiting for a provider after `GYARD_REMOTE_TIMEOUT` (120 s).
- Cloud Run accepts request bodies up to 32 MiB, the same as gyard's default
  `GYARD_MAX_REQUEST_BYTES`.
- `GYARD_PROXY_HOPS=1` (the default) trusts the one `X-Forwarded-For` entry
  Cloud Run adds. Behind an external load balancer in front of Cloud Run, set
  it to 2.

Point `gslicer.org` at the service with a Cloud Run domain mapping or a
global external load balancer with a serverless NEG. The load balancer also
allows Cloud CDN for the WASM files and Cloud Armor rate limits.

### Rotating the vault key

Add a new key in front: `NEW,OLD` as a new version of `gyard-vault-keys`, and
redeploy. New secrets use `NEW`, old ones still decrypt with `OLD`. Drop `OLD`
once every secret has been re-saved.

## Compute Engine VM

On a Debian or Ubuntu VM, with Postgres either local or in Cloud SQL (reach
it over private IP or the Cloud SQL Auth Proxy):

```sh
sudo useradd --system --home /srv/gyard gyard
sudo mkdir -p /srv/gyard /etc/gyard
sudo git clone https://github.com/goat-coop/gyard /srv/gyard/app
# copy the built bundle to /srv/gyard/web
sudo python3 -m venv /srv/gyard/venv
sudo /srv/gyard/venv/bin/pip install /srv/gyard/app
sudo cp /srv/gyard/app/deploy/gyard.env.example /etc/gyard/gyard.env
sudo chmod 600 /etc/gyard/gyard.env       # fill in the values
sudo cp /srv/gyard/app/deploy/gyard.service /etc/systemd/system/
sudo systemctl enable --now gyard
```

The unit runs `alembic upgrade head` before each start, then gunicorn on
`127.0.0.1:8080`. Put a TLS reverse proxy in front: a Google load balancer,
or Caddy (`reverse_proxy 127.0.0.1:8080`) on the VM. Keep
`GYARD_PROXY_HOPS=1` for one proxy.
