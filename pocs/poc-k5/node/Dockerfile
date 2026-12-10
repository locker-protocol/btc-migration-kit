# POC-K5 runtime image: bitcoind and bitcoin-cli of the P2MR branch (jeanpablojp/bitcoin,
# p2mr-regtest, 58fcec08), built by `sh node.sh build` on the same base image. The build
# context is the folder holding the two binaries. This version of Bitcoin Core links no
# libevent: the base image's libc and libstdc++ are enough.
ARG BASE_IMAGE=debian:bookworm-slim
FROM ${BASE_IMAGE}
COPY bitcoind bitcoin-cli /usr/local/bin/
RUN useradd --system --create-home --home-dir /home/bitcoin bitcoin
USER bitcoin
WORKDIR /home/bitcoin
ENTRYPOINT ["bitcoind"]
