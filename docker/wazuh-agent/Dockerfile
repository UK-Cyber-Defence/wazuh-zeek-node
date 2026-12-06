# syntax=docker/dockerfile:1.7
# =============================================================================
#  UK Cyber Defence - Zeek node: Wazuh agent image
# -----------------------------------------------------------------------------
#  Ubuntu 26.04 LTS with the Wazuh agent, pinned to a version no newer than
#  the managers. Reads the Zeek logs from the shared volumes (read-only) and
#  forwards them to the Wazuh managers.
#
#  Build from the repository root:
#      docker compose build
#
#  Behind a TLS-inspecting proxy, give the build the proxy's CA bundle as a
#  secret (used for the build only):
#      docker build --secret id=build_ca,src=/path/to/ca.pem -f docker/wazuh-agent/Dockerfile .
# =============================================================================

ARG UBUNTU_IMAGE=ubuntu:26.04

# ------------------------------------------------------------- keyring ----
FROM ${UBUNTU_IMAGE} AS keyring
# Wazuh package signing key. The fingerprint is stable when Wazuh extends the
# key's expiry date, so only a new key would need this value changed.
ARG WAZUH_KEY_URL=https://packages.wazuh.com/key/GPG-KEY-WAZUH
ARG WAZUH_KEY_FINGERPRINT=0DCFCA5547B19D2A6099506096B3EE5F29111145
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=build_ca,required=false \
    set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gpg; \
    ca=(); if [[ -s /run/secrets/build_ca ]]; then ca=(--cacert /run/secrets/build_ca); fi; \
    curl -fsS --proto '=https' --tlsv1.2 "${ca[@]}" -o /tmp/wazuh.asc "${WAZUH_KEY_URL}"; \
    fpr="$(gpg --batch --show-keys --with-colons /tmp/wazuh.asc | awk -F: '$1 == "fpr" {print $10; exit}')"; \
    [[ "${fpr}" == "${WAZUH_KEY_FINGERPRINT}" ]] || { echo "Wazuh key fingerprint mismatch: ${fpr}" >&2; exit 1; }; \
    gpg --batch --dearmor -o /wazuh.gpg /tmp/wazuh.asc

# --------------------------------------------------------------- image ----
FROM ${UBUNTU_IMAGE}
ARG WAZUH_REPO=https://packages.wazuh.com/4.x/apt/
# Never newer than the Wazuh managers.
ARG WAZUH_AGENT_VERSION=4.14.11-1

LABEL org.opencontainers.image.title="UK Cyber Defence Zeek node - Wazuh agent" \
      org.opencontainers.image.description="Wazuh agent forwarding Zeek logs to the Wazuh managers" \
      org.opencontainers.image.vendor="UK Cyber Defence Ltd" \
      org.opencontainers.image.source="https://github.com/UK-Cyber-Defence/wazuh-zeek-node" \
      org.opencontainers.image.licenses="MIT"

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=keyring /wazuh.gpg /usr/share/keyrings/wazuh.gpg

RUN --mount=type=secret,id=build_ca,required=false \
    set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates procps; \
    ca=(); if [[ -s /run/secrets/build_ca ]]; then \
        install -m 0644 /run/secrets/build_ca /tmp/build_ca.pem; ca=(-o Acquire::https::CAInfo=/tmp/build_ca.pem); fi; \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${WAZUH_REPO} stable main" > /etc/apt/sources.list.d/wazuh.list; \
    apt-get "${ca[@]}" update; \
    apt-get "${ca[@]}" install -y --no-install-recommends "wazuh-agent=${WAZUH_AGENT_VERSION}"; \
    rm -f /etc/apt/sources.list.d/wazuh.list; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/build_ca.pem; \
    /var/ossec/bin/wazuh-control info

COPY --chown=root:root --chmod=0755 bin/wazuh-agent-configure bin/wazuh-agent-run /opt/zeek-node/bin/
COPY --chown=root:root --chmod=0644 VERSION /opt/zeek-node/VERSION
COPY --chown=root:root --chmod=0644 lib/common.sh lib/intel-lists.conf /opt/zeek-node/lib/
RUN chmod 0755 /opt/zeek-node /opt/zeek-node/bin /opt/zeek-node/lib

# Container defaults; the compose environment can override them.
ENV ZEEK_NODE_CONFIG=/etc/zeek-node/zeek-node.conf \
    WAZUH_HOST_MONITORING=no \
    WAZUH_REGISTRATION_PASSWORD_FILE=/run/secrets/wazuh_registration_password

VOLUME ["/var/lib/wazuh-agent", "/var/ossec/queue"]

HEALTHCHECK --interval=60s --timeout=10s --start-period=5m --start-interval=10s --retries=3 \
    CMD ["/bin/grep", "-q", "^status='connected'", "/var/ossec/var/run/wazuh-agentd.state"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/zeek-node/bin/wazuh-agent-run"]
