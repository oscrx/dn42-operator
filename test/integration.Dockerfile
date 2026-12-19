# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Linux integration tests: a real VRF, real WireGuard links and the BIRD from
# the router's own image (images/bird). Build that first: make bird-image.
# Run privileged (it creates links and network namespaces):
#   make integration
ARG BIRD_IMAGE=dn42-bird:dev
FROM docker.io/library/golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS go
FROM ${BIRD_IMAGE}
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends wireguard-tools ca-certificates gcc libc6-dev >/dev/null \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:/root/go/bin:$PATH DN42_INTEGRATION=1
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/root/go/pkg/mod go mod download
COPY . .
# Cache mounts keep the module and build caches between runs, so a change
# only recompiles the packages it touches.
RUN --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go test -c -tags integration -o /it-netdev ./internal/netdev \
 && go test -c -tags integration -o /it-controller ./internal/controller
ENTRYPOINT []
CMD ["sh", "-c", "set -e; bird --version; cd /src/internal/netdev && /it-netdev -test.v -test.run Integration; cd /src/internal/controller && /it-controller -test.v -test.run Integration"]
