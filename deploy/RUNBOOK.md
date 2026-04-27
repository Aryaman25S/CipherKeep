# CipherKeep — Deployment Runbook

## Prerequisites

- Fly.io account + `fly` CLI authenticated.
- Cloudflare R2 (or any S3-compatible) bucket for blob storage. R2 is free tier-friendly and zero egress.
- Postgres database. Fly Postgres works; external (Neon, Supabase) also works as long as `CIPHERKEEP_DATABASE_URL` is reachable from the Fly app.

## One-time setup

```bash
# From the repo root
fly launch --no-deploy --copy-config              # picks up deploy/fly.toml
fly volumes create cipherkeep_var --size 1 --region iad

# Mint long-term server secrets
fly secrets set \
  CIPHERKEEP_AUTH_KEY=$(openssl rand -hex 32) \
  CIPHERKEEP_AUDIT_KEY=$(openssl rand -hex 32) \
  CIPHERKEEP_DATABASE_URL='postgres://...' \
  CIPHERKEEP_S3_ENDPOINT='https://<account-id>.r2.cloudflarestorage.com' \
  CIPHERKEEP_S3_ACCESS_KEY='...' \
  CIPHERKEEP_S3_SECRET_KEY='...'
```

## Deploy

```bash
fly deploy
```

The Dockerfile builds the SPA, builds the Go server with the SPA embedded under `/app/web`, and boots a single binary on `:8080`. Fly's edge handles TLS.

## Pin the audit pubkey

After the first deploy, capture the audit pubkey and publish it in (a) this README, (b) the deployed HTML, (c) wherever else clients should pin it:

```bash
fly ssh console -C "/app/cipherkeep-audit pubkey print --remote http://localhost:8080"
```

Future TOFU-pinning errors in the browser surface this fingerprint in the console; users can compare against the published value to detect a server compromise.

## Rotating server-side secrets

- **Auth key (`CIPHERKEEP_AUTH_KEY`):** invalidates every per-user salt computed via HMAC under it. Rotating it forces every user to register with a new username (or the application would need to migrate user records). **Don't rotate this casually.**
- **Audit key (`CIPHERKEEP_AUDIT_KEY`):** invalidates every published STH. Clients pinning the old pubkey will refuse the new signatures and surface a tamper banner. The right way to rotate is to bring up a new instance with a new key and have clients re-pin out-of-band; we don't currently have an in-app key-rotation flow for this and would treat it as a fresh deploy.

## Blob-store hygiene

Blobs in R2/S3 are addressed by their `file_id` (32 random hex). Deleted users' blobs are NOT garbage-collected automatically; a periodic sweeper that compares `file_id`s in the metadata DB against blobs in storage is a follow-up.

## Health and observability

- `GET /api/health` — green if the server can serve.
- `GET /api/version` — service identity.
- Server logs are JSON, one event per write to stdout. Fly aggregates them; pipe to your preferred sink.

## Local production-like run

```bash
docker build -f deploy/Dockerfile -t cipherkeep:local .
docker run --rm -p 8080:8080 \
  -e CIPHERKEEP_ENV=dev \
  -v "$PWD/var:/app/var" \
  cipherkeep:local
```

Dev mode generates auth + audit keys and persists them under `/app/var`. Use this to sanity-check the production image before deploying.
