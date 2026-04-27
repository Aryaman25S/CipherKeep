# Multi-stage build: build the client SPA, build the Go server, package both
# into a small runtime image. The Go server serves the SPA from its embedded
# static-asset directory in production.
#
# Build from the repo root:
#   docker build -f deploy/Dockerfile -t cipherkeep:local .

# ---------- stage 1: client (Vite SPA) ----------
FROM node:20-alpine AS client-build
WORKDIR /app
RUN corepack enable
COPY pnpm-lock.yaml pnpm-workspace.yaml package.json ./
COPY client/package.json client/
RUN pnpm install --frozen-lockfile
COPY client/ client/
RUN cd client && pnpm build

# ---------- stage 2: server (Go) ----------
FROM golang:1.22-alpine AS server-build
WORKDIR /src
RUN apk add --no-cache git
COPY server/go.mod server/go.sum ./server/
RUN cd server && go mod download
COPY server/ ./server/
# Ship the static SPA inside the binary's working directory; the server
# can serve from /app/web at runtime.
COPY --from=client-build /app/client/dist ./server/web
RUN cd server && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cipherkeep ./cmd/server
RUN cd server && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cipherkeep-audit ./cmd/audit

# ---------- stage 3: runtime ----------
FROM alpine:3.19
RUN apk add --no-cache ca-certificates && \
    addgroup -S cipherkeep && adduser -S -G cipherkeep cipherkeep
WORKDIR /app
COPY --from=server-build /out/cipherkeep /app/cipherkeep
COPY --from=server-build /out/cipherkeep-audit /app/cipherkeep-audit
COPY --from=server-build /src/server/web /app/web
RUN mkdir -p /app/var && chown -R cipherkeep:cipherkeep /app
USER cipherkeep
ENV CIPHERKEEP_ADDR=:8080 \
    CIPHERKEEP_BLOB_PATH=/app/var/blobs
EXPOSE 8080
ENTRYPOINT ["/app/cipherkeep"]
