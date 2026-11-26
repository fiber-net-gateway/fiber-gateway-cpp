# syntax=docker/dockerfile:1

FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    clang-18 \
    libc++-18-dev \
    libc++abi-18-dev \
    lld \
    ninja-build \
    openssl \
    python3 \
    python3-pip \
    && python3 -m pip install --no-cache-dir --break-system-packages "cmake>=4.1,<5" \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY . .

RUN cmake -S . -B /build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=clang-18 \
    -DCMAKE_CXX_COMPILER=clang++-18 \
    -DFIBER_USE_LIBCXX=ON \
    -DFIBER_STATIC_LIBCXX=OFF \
    -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld" \
    -DFIBER_BUILD_TESTS=OFF \
    -DFIBER_BUILD_EXAMPLES=OFF \
    -DFIBER_BUILD_NACOS=OFF \
    -DFIBER_BUILD_CAT=OFF \
    -DFIBER_BUILD_PROMETHEUS=OFF \
    -DFIBER_BUILD_HTTP_COMPRESSION=ON \
    -DFIBER_BUILD_APPS=ON \
    -DFIBER_ENABLE_LTO=ON \
    && cmake --build /build --target fiber_app_lite_nginx --parallel "$(nproc)"

# Stage runtime config and generate a self-signed certificate for out-of-the-box HTTP/2 + HTTP/3 demo use.
RUN mkdir -p /etc/lite_nginx/certs \
    && cp /src/apps/lite_nginx/conf/docker.conf /etc/lite_nginx/lite_nginx.conf \
    && cp -r /src/apps/lite_nginx/conf/scripts /etc/lite_nginx/scripts \
    && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout /etc/lite_nginx/certs/key.pem \
        -out /etc/lite_nginx/certs/cert.pem \
        -days 365 -nodes \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    && /build/apps/lite_nginx --check-config --config /etc/lite_nginx/lite_nginx.conf

FROM ubuntu:24.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libc++1-18 \
    libc++abi1-18 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/apps/lite_nginx /usr/local/bin/lite_nginx
COPY --from=builder /etc/lite_nginx /etc/lite_nginx

EXPOSE 8080/tcp 8443/tcp 8443/udp

ENTRYPOINT ["lite_nginx"]
CMD ["--config", "/etc/lite_nginx/lite_nginx.conf"]
