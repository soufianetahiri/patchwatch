# syntax=docker/dockerfile:1

# ---- build the CLI ---------------------------------------------------------
FROM rust:1.93-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin patchwatch

# ---- runtime: Ghidra + ghidriff + the local Winbindex mirror ---------------
# The upstream ghidriff image pins pyghidra 2.2.1 (Ghidra 11.3) but ships
# ghidriff 1.0.0, whose version-tracking diff calls an API that only exists in
# Ghidra 12. Install Ghidra 12.2 + pyghidra 3.x + ghidriff 1.1.0 so the diff
# actually runs, and drop the user-site copies that shadowed /usr/local.
FROM ghcr.io/clearbluejar/ghidriff:latest

USER root
ENV GHIDRA_INSTALL_DIR=/opt/ghidra_12.2_PUBLIC

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/ghidra.zip \
      https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
 && unzip -q /tmp/ghidra.zip -d /opt \
 && rm -f /tmp/ghidra.zip \
 && test -x "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"

RUN rm -rf /home/vscode/.local/lib/python3.13/site-packages/ghidriff* \
           /home/vscode/.local/lib/python3.13/site-packages/pyghidra* \
           /home/vscode/.local/bin/ghidriff

RUN pip install --upgrade --force-reinstall "pyghidra>=3.0,<4" "ghidriff==1.1.0" \
 && pip check

# ---- PatchWatch ------------------------------------------------------------
COPY --from=build /src/target/release/patchwatch /app/patchwatch
# Static Winbindex metadata mirror (the binaries themselves come from Microsoft's
# public symbol server; Winbindex only indexes links). Served internally on
# 127.0.0.1:8088 by the entrypoint so container lookups never leave the pod.
COPY winbindex /app/winbindex
COPY docker/config.yaml /app/config.yaml
COPY docker/entrypoint.sh /app/entrypoint.sh
RUN chmod 0755 /app/patchwatch /app/entrypoint.sh \
 && printf '#!/bin/sh\nexec /app/patchwatch --config /app/config.yaml "$@"\n' > /usr/local/bin/patchwatch-cli \
 && chmod 0755 /usr/local/bin/patchwatch-cli \
 && mkdir -p /data/ghidriff /data/logs

WORKDIR /data
# CLI only: no PatchWatch web UI is started. The UI lives in Asteroid; this
# container is the pipeline (poll / analyze / export-poc-context).
ENTRYPOINT ["/app/entrypoint.sh"]
