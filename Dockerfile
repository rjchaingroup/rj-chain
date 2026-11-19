# RJ Chain node – multi-stage build (amd64 + arm64)
FROM rust:1.90-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin rj-chain --bin rj-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data rj \
 && mkdir -p /data && chown rj:rj /data && chmod 700 /data
COPY --from=build /src/target/release/rj-chain /src/target/release/rj-cli /usr/local/bin/
COPY networks /networks
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/entrypoint.sh
USER rj
VOLUME /data
EXPOSE 8545
ENV RJ_CHAIN_DATA=/data RJ_NETWORK=rj-testnet-1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
