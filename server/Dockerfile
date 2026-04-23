FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cipherkeep-server ./cmd/server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/cipherkeep-audit  ./cmd/audit

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cipherkeep-server /usr/local/bin/cipherkeep-server
COPY --from=build /out/cipherkeep-audit  /usr/local/bin/cipherkeep-audit
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/cipherkeep-server"]
