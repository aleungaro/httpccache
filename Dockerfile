# Multi-stage hardened production build for httpccache (C++23)
#
# Default zero-dependency HTTP/1.1 build (zero OpenSSL / nghttp2 linkage):
#   docker build -t httpccache:2.2.1 .
#
# Opt-in native TLS 1.3 ingress + upstream HTTPS/mTLS:
#   docker build --build-arg ENABLE_TLS=ON -t httpccache:2.2.1-tls .
#
# Opt-in TLS 1.3 + HTTP/2 ingress (ENABLE_H2=ON automatically enables TLS):
#   docker build --build-arg ENABLE_H2=ON -t httpccache:2.2.1-h2 .
#
# Benchmark/loadgen tools image:
#   docker build --target tools -t httpccache:tools .
#
# Production supply-chain hardening (immutable base-image digest pinning):
#   Pass a verified SHA-256 digest via BASE_IMAGE in CI/CD so builds are bit-reproducible:
#     docker build --build-arg BASE_IMAGE=debian:trixie-slim@sha256:<digest> -t httpccache:prod .
#   Inspect current upstream digests with:
#     docker buildx imagetools inspect debian:trixie-slim
ARG BASE_IMAGE=debian:trixie-slim
ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

FROM ${BASE_IMAGE} AS builder

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    extra_pkgs=""; \
    if [ "${effective_tls}" = "ON" ]; then extra_pkgs="${extra_pkgs} libssl-dev"; fi; \
    if [ "${ENABLE_H2}" = "ON" ]; then extra_pkgs="${extra_pkgs} libnghttp2-dev pkg-config"; fi; \
    apt-get update && apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
        ${extra_pkgs} \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY src/ src/
COPY tools/ tools/

# HTTPCCACHE_HARDENING=ON enables Full RELRO, explicit PIE, NX stack, -fstack-protector-strong,
# -fstack-clash-protection, -D_FORTIFY_SOURCE=3, -D_GLIBCXX_ASSERTIONS, and compiler-supported
# auto-var zero-initialization / control-flow integrity flags.
RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    cmake -S . -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DHTTPCCACHE_BUILD_TESTS=OFF \
        -DHTTPCCACHE_BUILD_TOOLS=ON \
        -DHTTPCCACHE_HARDENING=ON \
        -DHTTPCCACHE_ENABLE_TLS="${effective_tls}" \
        -DHTTPCCACHE_ENABLE_H2="${ENABLE_H2}" \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON \
    && cmake --build /build -j"$(nproc)" --target httpccache bench_origin loadgen

# Optional benchmark/loadgen tools stage (omitted from minimal runtime image; unprivileged uid=65532)
FROM ${BASE_IMAGE} AS tools

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    if [ "${effective_tls}" = "ON" ]; then \
        apt-get update; \
        if apt-cache show libssl3t64 >/dev/null 2>&1; then \
            ssl_pkg="libssl3t64"; \
        else \
            ssl_pkg="libssl3"; \
        fi; \
        apt-get install -y --no-install-recommends "${ssl_pkg}" ca-certificates; \
        rm -rf /var/lib/apt/lists/*; \
    fi

COPY --from=builder /build/bench_origin /usr/local/bin/bench_origin
COPY --from=builder /build/loadgen /usr/local/bin/loadgen
USER 65532:65532

# Minimal hardened production runtime image:
# - Default build (ENABLE_TLS=OFF, ENABLE_H2=OFF) installs zero extra runtime packages.
# - Opt-in TLS/H2 installs only libssl3t64/libssl3 + ca-certificates (+ libnghttp2-14 for H2).
# - Runs strictly as unprivileged non-root uid=10001 / gid=10001 (/usr/sbin/nologin, no home dir).
# - L2 disk cache dir (/var/cache/httpccache) is mode 0700 owned by 10001:10001.
# - Recommended container runtime flags (matches docker/docker-compose.yml):
#     --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --pids-limit=64
FROM ${BASE_IMAGE} AS runtime

ARG ENABLE_TLS=OFF
ARG ENABLE_H2=OFF

LABEL org.opencontainers.image.title="httpccache" \
      org.opencontainers.image.description="C++23 HTTP/1.1 & opt-in TLS 1.3/HTTP/2 caching reverse proxy for Linux" \
      org.opencontainers.image.version="2.2.1" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN set -eu; \
    effective_tls="${ENABLE_TLS}"; \
    if [ "${ENABLE_H2}" = "ON" ]; then effective_tls="ON"; fi; \
    if [ "${effective_tls}" = "ON" ]; then \
        apt-get update; \
        if apt-cache show libssl3t64 >/dev/null 2>&1; then \
            ssl_pkg="libssl3t64"; \
        else \
            ssl_pkg="libssl3"; \
        fi; \
        rt_pkgs="${ssl_pkg} ca-certificates"; \
        if [ "${ENABLE_H2}" = "ON" ]; then rt_pkgs="${rt_pkgs} libnghttp2-14"; fi; \
        apt-get install -y --no-install-recommends ${rt_pkgs}; \
        rm -rf /var/lib/apt/lists/*; \
    fi; \
    groupadd --gid 10001 --system httpccache \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin httpccache \
    && mkdir -p /etc/httpccache /var/cache/httpccache \
    && chown 10001:10001 /var/cache/httpccache \
    && chmod 0700 /var/cache/httpccache

COPY --from=builder /build/httpccache /usr/local/bin/httpccache
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 10001:10001
EXPOSE 8080
# Optional admin listener (when [admin].enabled = true, default 127.0.0.1:9090 or 0.0.0.0:9090 in K8s)
# EXPOSE 9090
VOLUME ["/var/cache/httpccache"]

# Default TCP listener probe works whether [admin] is enabled or disabled.
# When [admin] is enabled (e.g. Kubernetes / orchestrators), prefer HTTP probes against
# the admin listener:
#   - Liveness:  GET /healthz  (200 while event loop is alive)
#   - Readiness: GET /readyz   (200 when ready; 503 during SIGTERM drain or total backend outage)
HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
    CMD ["/usr/local/bin/httpccache", "--healthcheck", "127.0.0.1:8080"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]
