#/*
# * Copyright (C) 2022 Intel Corporation
# * SPDX-License-Identifier: BSD-3-Clause
# */

# Multi-stage Dockerfile: build cfssl/cfssljson in a builder stage, copy only binaries into final image
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS builder

WORKDIR /src/cfssl

# allow optional CFSSL_TAG override at build time; if empty, resolve latest
ARG CFSSL_TAG
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates && \
    CFSSL_TAG="${CFSSL_TAG:-$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/cloudflare/cfssl/releases/latest | sed -E 's:.*/::')}" && \
    echo "Building cfssl ${CFSSL_TAG}" && \
    git clone --depth 1 --branch "${CFSSL_TAG}" https://github.com/cloudflare/cfssl.git /src/cfssl && \
    # ensure modules on and update x/crypto to latest to avoid CVEs
    go env -w GO111MODULE=on && \
    go get golang.org/x/crypto@latest && \
    go get google.golang.org/protobuf@latest && \
    go mod tidy && \
    go mod vendor && \
    # build binaries into /out
    mkdir -p /out && \
    go build -o /out/cfssl ./cmd/cfssl && \
    go build -o /out/cfssljson ./cmd/cfssljson && \
    chmod 0755 /out/cfssl /out/cfssljson && \
    # cleanup builder apt caches
    apt-get clean && rm -rf /var/lib/apt/lists/*

# Dependabot can update kubectl by tracking this image tag.
FROM registry.k8s.io/kubectl:v1.38.0@sha256:7e9c684fa950b451d3e0a1a70f58ed5896873280819abdf83987bddbac65e9c5 AS kubectl

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=kubectl --chmod=0755 /bin/kubectl /usr/local/bin/kubectl

RUN set -eux; \
    apt-get update && \
    apt-get -yq upgrade --no-install-recommends && \
    apt-get -yq install --no-install-recommends ca-certificates curl && \
    mkdir -p /secrets && touch /.container-env && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# This container is an init/setup container (runs to completion); health checking is not applicable.
HEALTHCHECK NONE

# copy the cfssl binaries from builder stage (no Go runtime or sources remain)
COPY --from=builder --chown=root:root --chmod=0755 /out/cfssl /usr/local/bin/cfssl
COPY --from=builder --chown=root:root --chmod=0755 /out/cfssljson /usr/local/bin/cfssljson
COPY --chmod=0755 nats/download-tls-certs.sh /download-tls-certs.sh
COPY --chmod=0755 nats/entrypoint.sh /entrypoint.sh

USER 503
ENTRYPOINT [ "/entrypoint.sh" ]
