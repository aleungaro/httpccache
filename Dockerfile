# Multi-stage production build for httpccache (C++23, zero external deps)
# Build runtime image: docker build -t httpccache:latest .
# Build tools image:   docker build --target tools -t httpccache:tools .

FROM debian:trixie-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        g++ \
        cmake \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt CMakePresets.json ./
COPY src/ src/
COPY tools/ tools/

RUN cmake -S . -B /build \
        -DCMAKE_BUILD_TYPE=Release \
        -DHTTPCCACHE_BUILD_TESTS=OFF \
        -DHTTPCCACHE_BUILD_TOOLS=ON \
        -DHTTPCCACHE_HARDENING=ON \
        -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON \
    && cmake --build /build -j"$(nproc)" --target httpccache bench_origin loadgen

# Optional benchmark/loadgen tools stage (omitted from minimal runtime image)
FROM debian:trixie-slim AS tools

COPY --from=builder /build/bench_origin /usr/local/bin/bench_origin
COPY --from=builder /build/loadgen /usr/local/bin/loadgen
USER 65532:65532

# Minimal hardened production runtime image (httpccache binary only, non-root uid=10001)
FROM debian:trixie-slim AS runtime

RUN groupadd --gid 10001 --system httpccache \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin httpccache \
    && mkdir -p /etc/httpccache /var/cache/httpccache \
    && chown 10001:10001 /var/cache/httpccache \
    && chmod 0700 /var/cache/httpccache

COPY --from=builder /build/httpccache /usr/local/bin/httpccache
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 10001:10001
EXPOSE 8080
VOLUME ["/var/cache/httpccache"]

HEALTHCHECK --interval=10s --timeout=2s --retries=3 \
    CMD ["/usr/local/bin/httpccache", "--healthcheck", "127.0.0.1:8080"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]
