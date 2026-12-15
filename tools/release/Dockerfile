# The release tools: Helm, cosign and Syft from install-tools.sh.
# A local image only, never pushed:
#   docker build -t qualor-release-tools:local tools/release
# Pinned by version and digest (multi-arch index), the same base as tools/analyzers/Dockerfile.
FROM node:22.24.0-bookworm@sha256:a9d1a8d55c021ed343f07bf360b214da01a663c00e1ea1ab925e64b296611a31
COPY install-tools.sh /tmp/install-tools.sh
RUN sh /tmp/install-tools.sh && rm /tmp/install-tools.sh
# The container runs with a read-only root and a tmpfs /tmp: every tool keeps its state there.
# Syft never checks for a newer version (the container has no network anyway).
ENV PATH=/opt/qualor-release/bin:$PATH \
    HOME=/tmp \
    HELM_CACHE_HOME=/tmp/helm/cache \
    HELM_CONFIG_HOME=/tmp/helm/config \
    HELM_DATA_HOME=/tmp/helm/data \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    DOCKER_CONFIG=/tmp/.docker
# The tools run as one-off commands, not a service.
HEALTHCHECK NONE
USER node
WORKDIR /work
