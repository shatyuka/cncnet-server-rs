FROM alpine:3 AS builder

ARG http_proxy
ARG https_proxy

RUN apk add --no-cache cargo openssl-dev

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM alpine:3

RUN apk add --no-cache ca-certificates libgcc libssl3 \
    && addgroup -S cncnet \
    && adduser -S -D -H -G cncnet cncnet

COPY --from=builder /build/target/release/cncnet-server /usr/local/bin/cncnet-server

USER cncnet

EXPOSE 50000/udp 50000/tcp 50001/udp 50002/udp 3478/udp

ENV CNCNET_NAME="CnCNet Server"

ENTRYPOINT ["cncnet-server"]
