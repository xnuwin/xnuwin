# The Rust toolchain for bridge/ (metal2vulkan's runtime as a macOS dylib), with no Apple SDK: rustc's macOS target,
# clang and lld from Debian, and a linker wrapper (mac-cc) that links against text stubs (docker/mac-stubs) and lets
# every symbol bind when the dylib loads in the macOS process. An image, so nothing is installed on the machine:
#   docker build -t xnuwin-gpu-rust -f docker/rust.Dockerfile docker
# Remove it with `docker rmi xnuwin-gpu-rust` (and its volumes: `docker volume rm xnuwin-gpu-work xnuwin-gpu-cargo`).
FROM rust:1.100
RUN apt-get update && apt-get install -y --no-install-recommends clang lld && rm -rf /var/lib/apt/lists/* \
 && rustup target add x86_64-apple-darwin
COPY mac-stubs /opt/mac-stubs
COPY mac-cc /usr/local/bin/mac-cc
# libSystem under every name rustc links (all of them are libSystem on a Mac); LF line endings
RUN sed -i 's/\r$//' /usr/local/bin/mac-cc /opt/mac-stubs/*.tbd && chmod 755 /usr/local/bin/mac-cc \
 && for n in c m iconv resolv pthread dl objc; do cp /opt/mac-stubs/libSystem.tbd /opt/mac-stubs/lib$n.tbd; done
