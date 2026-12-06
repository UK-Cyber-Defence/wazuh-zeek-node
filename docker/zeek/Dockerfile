# syntax=docker/dockerfile:1.7
# =============================================================================
#  UK Cyber Defence - Zeek node: Zeek image
# -----------------------------------------------------------------------------
#  Ubuntu 26.04 LTS with Zeek (LTS series from the Zeek project's openSUSE
#  Build Service repository) and the sensor scripts. The repository key is
#  fetched at build time and must match the pinned fingerprint.
#
#  Build from the repository root:
#      docker compose build
#
#  The CISA ICSNPP parsers (ZEEK_ICS=yes) are compiled in a build stage of
#  their own, so the compilers and sources never reach the image. Leave them
#  out, which saves several minutes of build time, with:
#      docker compose build --build-arg ICS_PARSERS=no
#
#  Behind a TLS-inspecting proxy, give the build the proxy's CA bundle as a
#  secret; it is used for the build only and is not kept in the image:
#      docker build --secret id=build_ca,src=/path/to/ca.pem -f docker/zeek/Dockerfile .
# =============================================================================

ARG UBUNTU_IMAGE=ubuntu:26.04

# ------------------------------------------------------------- keyring ----
FROM ${UBUNTU_IMAGE} AS keyring
ARG ZEEK_REPO=https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04
# security:zeek OBS project key (expires 2029-01-25)
ARG ZEEK_KEY_FINGERPRINT=F9FA0223B56B116C363737EF5DA57BDD6DD785CA
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN --mount=type=secret,id=build_ca,required=false \
    set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gpg; \
    ca=(); if [[ -s /run/secrets/build_ca ]]; then ca=(--cacert /run/secrets/build_ca); fi; \
    curl -fsS --proto '=https' --tlsv1.2 "${ca[@]}" -o /tmp/zeek.asc "${ZEEK_REPO}/Release.key"; \
    fpr="$(gpg --batch --show-keys --with-colons /tmp/zeek.asc | awk -F: '$1 == "fpr" {print $10; exit}')"; \
    [[ "${fpr}" == "${ZEEK_KEY_FINGERPRINT}" ]] || { echo "Zeek repository key fingerprint mismatch: ${fpr}" >&2; exit 1; }; \
    gpg --batch --dearmor -o /zeek.gpg /tmp/zeek.asc

# ----------------------------------------------------------- ICS build ----
# Builds the parsers pinned in lib/ics-packages.conf with zkg and hands on
# only the compiled plugins, their scripts and the record of what was built.
FROM ${UBUNTU_IMAGE} AS ics
ARG ZEEK_REPO=https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04
ARG ZEEK_SERIES=9.0
ARG ZEEK_VERSION=
ARG ICS_PARSERS=yes
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=keyring /zeek.gpg /usr/share/keyrings/zeek.gpg
COPY --chmod=0644 lib/common.sh lib/ics-packages.conf /opt/zeek-node/lib/
COPY --chmod=0755 bin/zeek-node-ics-install /opt/zeek-node/bin/
RUN --mount=type=secret,id=build_ca,required=false \
    set -eux; \
    install -d /out/plugins /out/site /out/node; \
    [[ "${ICS_PARSERS}" == yes ]] || exit 0; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    ca=(); if [[ -s /run/secrets/build_ca ]]; then \
        install -m 0644 /run/secrets/build_ca /tmp/build_ca.pem; ca=(-o Acquire::https::CAInfo=/tmp/build_ca.pem); \
        export GIT_SSL_CAINFO=/tmp/build_ca.pem; fi; \
    echo "deb [signed-by=/usr/share/keyrings/zeek.gpg] ${ZEEK_REPO}/ /" > /etc/apt/sources.list.d/zeek.list; \
    apt-get "${ca[@]}" update; \
    ver="${ZEEK_VERSION:+=${ZEEK_VERSION}}"; \
    apt-get "${ca[@]}" install -y --no-install-recommends \
        "zeek-${ZEEK_SERIES}-core${ver}" "zeek-${ZEEK_SERIES}-core-dev${ver}" \
        "zeek-${ZEEK_SERIES}-spicy-dev${ver}" "zeek-${ZEEK_SERIES}-zkg${ver}" \
        cmake make g++ git libpcap-dev libssl-dev zlib1g-dev python3; \
    /opt/zeek-node/bin/zeek-node-ics-install; \
    rm -f /tmp/build_ca.pem
# zkg links some plugins' scripts into its clone of their source, which
# stays behind in this stage: replace each such link with what it points at.
# Relative links inside a plugin (such as spicy-modules -> .) are kept.
RUN set -eux; \
    [[ -s /opt/zeek-node/ics-installed ]] || exit 0; \
    cp -a /opt/zeek/lib/zeek/plugins/packages /out/plugins/; \
    cp -a /opt/zeek/share/zeek/site/packages /out/site/; \
    cp -a /opt/zeek-node/ics-installed /out/node/; \
    find /out -type l -lname '/opt/zeek/var/*' -print0 | \
        while IFS= read -r -d '' link; do \
            target="$(readlink -f "${link}")"; rm -- "${link}"; cp -a -- "${target}" "${link}"; \
        done; \
    ! find /out -type l -lname '/*' | grep -q .

# --------------------------------------------------------------- image ----
FROM ${UBUNTU_IMAGE}
ARG ZEEK_REPO=https://download.opensuse.org/repositories/security:/zeek/xUbuntu_26.04
# Zeek release series. 9.0 is the current LTS line.
ARG ZEEK_SERIES=9.0
# Optional exact package version, for example 9.0.2-0. Empty: latest in series.
ARG ZEEK_VERSION=
# The Zeek package creates the zeek group; the image adds the user.
ARG ZEEK_UID=2000

LABEL org.opencontainers.image.title="UK Cyber Defence Zeek node" \
      org.opencontainers.image.description="Zeek network sensor feeding Wazuh managers" \
      org.opencontainers.image.vendor="UK Cyber Defence Ltd" \
      org.opencontainers.image.source="https://github.com/UK-Cyber-Defence/wazuh-zeek-node" \
      org.opencontainers.image.licenses="MIT"

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
COPY --from=keyring /zeek.gpg /usr/share/keyrings/zeek.gpg

RUN --mount=type=secret,id=build_ca,required=false \
    set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    ca=(); if [[ -s /run/secrets/build_ca ]]; then \
        install -m 0644 /run/secrets/build_ca /tmp/build_ca.pem; ca=(-o Acquire::https::CAInfo=/tmp/build_ca.pem); fi; \
    echo "deb [signed-by=/usr/share/keyrings/zeek.gpg] ${ZEEK_REPO}/ /" > /etc/apt/sources.list.d/zeek.list; \
    apt-get "${ca[@]}" update; \
    ver="${ZEEK_VERSION:+=${ZEEK_VERSION}}"; \
    apt-get "${ca[@]}" install -y --no-install-recommends \
        "zeek-${ZEEK_SERIES}-core${ver}" "zeekctl-${ZEEK_SERIES}${ver}" \
        python3 iproute2 ethtool procps util-linux; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/build_ca.pem; \
    getent group zeek >/dev/null || groupadd --system zeek; \
    useradd --system --uid "${ZEEK_UID}" --gid zeek --home-dir /opt/zeek --no-create-home \
            --shell /usr/sbin/nologin zeek; \
    /opt/zeek/bin/zeek --version

COPY --chown=root:root --chmod=0755 bin/zeek-node-configure bin/zeek-node-nic-tune bin/zeek-node-health \
     bin/zeek-node-first-seen bin/zeek-node-intel-sync bin/zeek-node-run bin/zeek-node-supervise bin/zeek-node-touch-logs /opt/zeek-node/bin/
COPY --chown=root:root --chmod=0644 VERSION /opt/zeek-node/VERSION
COPY --chown=root:root --chmod=0644 lib/common.sh lib/intel-lists.conf lib/ics-packages.conf /opt/zeek-node/lib/
COPY --chown=root:root --chmod=0755 bin/zeek-node-ics-install /opt/zeek-node/bin/
# The ICS parsers, when built (empty otherwise).
COPY --from=ics --chown=root:root /out/plugins/ /opt/zeek/lib/zeek/plugins/
COPY --from=ics --chown=root:root /out/site/ /opt/zeek/share/zeek/site/
COPY --from=ics --chown=root:root /out/node/ /opt/zeek-node/
COPY --chown=root:root --chmod=0644 zeek/site/ukcd-local.zeek /opt/zeek/share/zeek/site/
COPY --chown=root:root --chmod=0644 zeek/site/ukcd/ /opt/zeek/share/zeek/site/ukcd/

RUN set -eux; \
    chmod 0755 /opt/zeek-node /opt/zeek-node/bin /opt/zeek-node/lib /opt/zeek/share/zeek/site/ukcd; \
    install -d -m 0750 -o zeek -g zeek /opt/zeek/logs /opt/zeek/spool /var/lib/zeek-node; \
    echo "${ZEEK_SERIES}" > /opt/zeek-node/ZEEK_SERIES; \
    if [[ -s /opt/zeek-node/ics-installed ]]; then \
        /opt/zeek-node/bin/zeek-node-ics-install --check; \
        /opt/zeek/bin/zeek -N | grep -q ICSNPP; \
        /opt/zeek/bin/zeek -a packages; \
    fi

# ZEEK_NODE_CONTAINER tells the scripts they are not on the host: the health
# record then says nothing about the host's operating system updates.
ENV ZEEK_NODE_CONFIG=/etc/zeek-node/zeek-node.conf \
    ZEEK_NODE_CONTAINER=yes

VOLUME ["/opt/zeek/logs", "/opt/zeek/spool", "/var/lib/zeek-node"]

HEALTHCHECK --interval=60s --timeout=10s --start-period=10m --start-interval=10s --retries=3 \
    CMD ["/opt/zeek-node/bin/zeek-node-health", "--status"]

STOPSIGNAL SIGTERM
ENTRYPOINT ["/opt/zeek-node/bin/zeek-node-run"]
