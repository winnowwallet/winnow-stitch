# syntax=docker/dockerfile:1
# Winnow's Lean code as a library STITCH++ can fuzz (stitch.c.mov). Lean writes C; `instrument` compiles that C a
# second time with $CC, which adds the fuzzer's coverage instrumentation.
#   STITCH_BASE  base image: clang, the STITCH++ runtime, and CC/CXX that add instrumentation.
#   source       build context: this repository.
ARG STITCH_BASE
FROM ${STITCH_BASE}

RUN apt-get update && apt-get install -y --no-install-recommends zstd && rm -rf /var/lib/apt/lists/*

# Lean, the release Lean/lean-toolchain names, from its own release page.
COPY --from=source Lean/lean-toolchain /tmp/lean-toolchain
RUN version="$(sed 's/.*:v//' /tmp/lean-toolchain)" \
 && case "$(dpkg --print-architecture)" in arm64) arch=linux_aarch64 ;; *) arch=linux ;; esac \
 && curl -sSfL "https://github.com/leanprover/lean4/releases/download/v${version}/lean-${version}-${arch}.tar.zst" \
      -o /tmp/lean.tar.zst \
 && mkdir -p /opt/lean && tar --zstd -xf /tmp/lean.tar.zst -C /opt/lean --strip-components=1 && rm /tmp/lean.tar.zst
# After the image's own tools: Lean ships a clang, and $CC must find the image's.
ENV PATH=$PATH:/opt/lean/bin

# A Lean `panic!` or an `Array` index out of bounds prints a line and carries on with a default value unless this
# is set; with it the process aborts, which the fuzzer reports (Lean/TestKit/Fuzz.lean).
ENV LEAN_ABORT_ON_PANIC=1

# Not a checkout's own build: Lake's directory here is the cache mount below.
COPY --from=source --exclude=.lake Lean /src/Lean
COPY instrument /opt/winnow/instrument
WORKDIR /src/Lean

# Lake's build directory is a cache mount, so a change to the Lean source rebuilds only the modules it reaches.
# What the harness needs is copied out of it to /opt/winnow:
#   fuzz          Lean's own build of the fuzz executable, uninstrumented: `gen` runs it for the seeds
#   libwinnow.a   every module the executable reaches, compiled with the fuzzer's instrumentation
RUN --mount=type=cache,target=/src/Lean/.lake,sharing=locked \
    lake build fuzz \
 && cp .lake/build/bin/fuzz /opt/winnow/fuzz \
 && sh /opt/winnow/instrument .lake /opt/winnow/libwinnow.a
