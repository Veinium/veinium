# Veinium (VNM) node + explorer image.
#
#   docker build --build-arg VERSION=1.0.0 -t veinium:1.0.0 .
#   docker run -d --name veinium -p 17740:17740 -v veinium-testnet:/data veinium:1.0.0            # testnet
#   docker run -d --name veinium -e VEINIUM_NETWORK=mainnet -p 7740:7740 -v veinium-main:/data veinium:1.0.0
#   docker exec veinium veinium-cli -network testnet -datadir /data getblockchaininfo
#
# The container runs as the unprivileged user "veinium" (uid 10001). veiniumd keeps its data in /data and listens
# for RPC on 0.0.0.0 inside the container (cookie auth, /data/.cookie): never publish the RPC port to the internet.
# See docker-compose.yml for node + explorer and docs/running-a-node.md.

# Base images are pinned by digest, so the same Dockerfile always builds on the same bytes. Dependabot proposes the
# new digest when a tag moves (.github/dependabot.yml, ecosystem docker).
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-p=1 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG VERSION=1.0.0-dev
RUN set -eux; \
    for c in veiniumd veinium-cli veinium-explorer; do \
        go build -trimpath -buildvcs=false \
            -ldflags "-s -w -buildid= -X github.com/Veinium/veinium/internal/version.Version=${VERSION}" \
            -o /out/$c ./cmd/$c; \
    done; \
    /out/veiniumd -version

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
ARG VERSION=1.0.0-dev
LABEL org.opencontainers.image.title="Veinium" \
      org.opencontainers.image.description="Veinium (VNM) full node, RPC client and block explorer" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.url="https://veinium.org"
RUN apk add --no-cache ca-certificates tini \
    && addgroup -S -g 10001 veinium \
    && adduser -S -D -H -u 10001 -G veinium -h /data veinium \
    && mkdir -p /data /explorer \
    && chown veinium:veinium /data /explorer \
    && chmod 0700 /data
COPY --from=build /out/ /usr/local/bin/
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

# mainnet, testnet or regtest
ENV VEINIUM_NETWORK=testnet
USER veinium
WORKDIR /data
VOLUME ["/data"]
# P2P and RPC: mainnet 7740/7741, testnet 17740/17741, regtest 27740/27741; explorer 8090.
EXPOSE 7740 17740 7741 17741 8090

HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD veinium-cli -network "$VEINIUM_NETWORK" -datadir /data getblockcount > /dev/null || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["veiniumd"]
