# Copyright (C) 2025 Intel Corporation
# SPDX-License-Identifier: BSD-3-Clause

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

LABEL org.label-schema.name="Trustagent Agent" \
    org.label-schema.vendor="Intel Corporation" \
    org.label-schema.license="BSD-3-Clause" \
    org.label-schema.url="https://github.com/open-edge-platform/trusted-compute"

RUN apt-get update -y && \
    apt-get upgrade -y --no-install-recommends && \
    apt-get install -y --no-install-recommends libtss2-esys-3.0.2-0t64 && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /opt/trustagent/var/system-info/ /opt/trustagent/var/ramfs /var/log/trustagent /config/

# Copy files in a single layer to reduce image size
COPY cmd/tagent/tagent /usr/bin/tagent
COPY build/image/tagent/entrypoint.sh /entrypoint.sh
COPY upgrades/tagent/config/* /config/
COPY pkg/lib/common/upgrades/container_upgrade.sh /container_upgrade.sh
COPY pkg/lib/common/upgrades/config_upgrade.sh /config_upgrade.sh
COPY pkg/lib/common/upgrades/config-upgrade /config-upgrade

# Set permissions in a single RUN command
RUN touch /.container-env && \
    chmod +x /entrypoint.sh /container_upgrade.sh /config_upgrade.sh && \
    chmod -R +x /config /config-upgrade

# Add a user and switch to it
USER 503

CMD ["/entrypoint.sh"]
