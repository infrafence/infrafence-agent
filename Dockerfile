FROM golang:1.27-alpine AS builder

RUN apk add --no-cache git

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=0.0.0
ARG BUILD_TAGS=""
# The frozen Go Cryptographic Module (CMVP certificate #5581). FIPS mode stays
# off unless the container sets INFRAFENCE_FIPS=true (docker-entrypoint.sh).
# The check after the build refuses an earlier iteration of v1.26.0 (Go before
# 1.27.5): only the v1.26.0-cd900eea snapshot is the validated one.
ARG GOFIPS140=v1.26.0
ARG GOFIPS140_SNAPSHOT=v1.26.0-cd900eea
RUN CGO_ENABLED=0 GOFIPS140=${GOFIPS140} GOOS=linux go build \
    -tags "${BUILD_TAGS}" \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /infrafence-agent \
    ./cmd/infrafence-agent \
 && { [ "${GOFIPS140}" = off ] || go version -m /infrafence-agent | grep -E "^[[:space:]]+build[[:space:]]+GOFIPS140=${GOFIPS140_SNAPSHOT}\$"; }

# ── Runtime ──────────────────────────────────────────────────────────────────
FROM alpine:3.25

RUN apk add --no-cache \
    iptables \
    ip6tables \
    ipset \
    ca-certificates \
    curl \
    bash

COPY --from=builder /infrafence-agent /usr/local/bin/infrafence-agent
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh /usr/local/bin/infrafence-agent

ARG VERSION
ENV INFRAFENCE_CONFIG=/etc/infrafence/config.json
ENV INFRAFENCE_SERVER_URL=https://infrafence.com
ENV INFRAFENCE_VERSION=${VERSION}

ENTRYPOINT ["docker-entrypoint.sh"]
