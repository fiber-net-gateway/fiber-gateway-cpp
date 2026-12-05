# quic-interop-runner endpoint image (feature/quic_interop_runner_plan.md §1.3).
# No "# syntax=docker/dockerfile:1" directive on purpose: this file uses no
# frontend features beyond the legacy ones, and resolving the frontend image
# from a registry mirror makes the build fail whenever the mirror is down.
# Stage 1 mirrors the root Dockerfile toolchain (Ubuntu 24.04, g++ + Ninja +
# CMake >= 4.1) and builds only the interop binaries; stage 2 is the official
# QNS endpoint image with the binaries and our entrypoint.
#
#   docker build -t fiber-quic-interop:latest -f tests/interop/Dockerfile .

FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    g++ \
    ninja-build \
    python3 \
    python3-pip \
    && python3 -m pip install --no-cache-dir --break-system-packages "cmake>=4.1,<5" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY CMakeLists.txt ./
COPY cmake/ cmake/
COPY tests/interop/CMakeLists.txt tests/interop/CMakeLists.txt
# @BORINGSSL_SEED@

# Pre-build BoringSSL in its own layer so edits to src/, include/, or
# tests/interop/*.cpp reuse the compiled libcrypto.a cache.
RUN mkdir -p src/dummy tests/interop \
    && printf 'void fiber_boringssl_prewarm_stub() {}\n' > src/dummy/stub.cpp \
    && printf 'int main() { return 0; }\n' > tests/interop/InteropCommon.cpp \
    && cp tests/interop/InteropCommon.cpp tests/interop/InteropServer.cpp \
    && cp tests/interop/InteropCommon.cpp tests/interop/InteropClient.cpp \
    && cmake -S . -B /build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER=gcc \
        -DCMAKE_CXX_COMPILER=g++ \
        -DCMAKE_CXX_SCAN_FOR_MODULES=OFF \
        -DFIBER_ENABLE_QLOG=ON \
        -DFIBER_BUILD_TESTS=OFF \
        -DFIBER_BUILD_EXAMPLES=OFF \
        -DFIBER_BUILD_APPS=OFF \
        -DFIBER_BUILD_QUIC_INTEROP=ON \
    && cmake --build /build --target crypto --parallel "$(nproc)" \
    && rm -rf src tests/interop/InteropCommon.cpp tests/interop/InteropServer.cpp tests/interop/InteropClient.cpp

COPY include/ include/
COPY src/ src/
COPY tests/interop/ tests/interop/

RUN cmake --build /build \
        --target fiber_quic_interop_server fiber_quic_interop_client \
        --parallel "$(nproc)"

FROM martenseemann/quic-network-simulator-endpoint:latest

COPY --from=builder /build/interop/fiber_quic_interop_server /usr/local/bin/fiber_quic_interop_server
COPY --from=builder /build/interop/fiber_quic_interop_client /usr/local/bin/fiber_quic_interop_client
COPY tests/interop/run_endpoint.sh /run_endpoint.sh

# The runner mounts /www (ro), /downloads and /certs (ro) per compose file;
# /logs holds the keylog (SSLKEYLOGFILE=/logs/keys.log) that it copies out.
RUN chmod +x /run_endpoint.sh \
    && mkdir -p /www /downloads /certs /logs/qlog

ENTRYPOINT ["/run_endpoint.sh"]
