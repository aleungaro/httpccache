# Multi-stage production build for httpccache (C++23, zero external deps)
# Build: docker build -t httpccache:latest .
# Run:   docker run --rm -p 8080:8080 -v "$PWD/config/httpccache.example.toml:/etc/httpccache/httpccache.toml:ro" httpccache:latest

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

FROM debian:trixie-slim AS runtime

RUN groupadd --gid 10001 --system httpccache \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin httpccache \
    && mkdir -p /etc/httpccache /var/cache/httpccache \
    && chown 10001:10001 /var/cache/httpccache \
    && chmod 0700 /var/cache/httpccache

COPY --from=builder /build/httpccache /usr/local/bin/httpccache
COPY --from=builder /build/bench_origin /usr/local/bin/bench_origin
COPY --from=builder /build/loadgen /usr/local/bin/loadgen
COPY config/httpccache.example.toml /etc/httpccache/httpccache.toml

USER 10001:10001
EXPOSE 8080
VOLUME ["/var/cache/httpccache"]

ENTRYPOINT ["/usr/local/bin/httpccache"]
CMD ["--config", "/etc/httpccache/httpccache.toml"]
