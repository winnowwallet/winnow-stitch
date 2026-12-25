# syntax=docker/dockerfile:1.7
# Winnow (winnowwallet/winnow-lean) built once with its own Lean toolchain (/src/Lean/lean-toolchain).
# STITCH++'s `stitch-build` compiles the generated C in /src/Lean/.lake/build/ir with selective
# SanitizerCoverage (`[lean] no_instrument` in stitch.toml).
ARG STITCH_BASE
FROM ${STITCH_BASE}

COPY --from=source Lean /src/Lean
WORKDIR /src/Lean
RUN rm -rf .lake \
 && (lake build Winnow TestKit fuzz || lake build Winnow TestKit fuzz) \
 && cp .lake/build/bin/fuzz /opt/winnow-fuzz \
 && chmod -R a+rwX /src /opt/elan
