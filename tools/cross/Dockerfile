# Cross-builds the Windows (x86_64, mingw-w64) and Linux (x86_64 and arm64) programs on any Docker host.
# On Windows, bitcoinconsensus links libsecp256k1 statically, which its header must be told (SECP256K1_STATIC),
# the C++ runtime must be linked in, not left as libstdc++-6.dll (absent on Windows),
# and its C++ code calls the ellswift module, which its build leaves out (the Mac and Linux linkers drop that call unused).
# Debian bullseye: glibc 2.31, so the Linux program runs on Ubuntu 20.04, Debian 11 and later.
FROM rust:1.90-bullseye
# Debian's mirrors sometimes drop long downloads: retry, and fetch one file per connection.
RUN printf 'Acquire::Retries "10";\nAcquire::http::Pipeline-Depth "0";\nAcquire::http::Timeout "60";\n' > /etc/apt/apt.conf.d/80retries
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 binutils-mingw-w64-x86-64 \
      gcc-x86-64-linux-gnu g++-x86-64-linux-gnu \
      gcc-aarch64-linux-gnu g++-aarch64-linux-gnu \
    && rm -rf /var/lib/apt/lists/*
RUN rustup target add x86_64-pc-windows-gnu x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu
ENV CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc-posix \
    CXX_x86_64_pc_windows_gnu=x86_64-w64-mingw32-g++-posix \
    AR_x86_64_pc_windows_gnu=x86_64-w64-mingw32-ar \
    CFLAGS_x86_64_pc_windows_gnu="-DSECP256K1_STATIC -DENABLE_MODULE_ELLSWIFT=1" \
    CXXFLAGS_x86_64_pc_windows_gnu=-DSECP256K1_STATIC \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc-posix \
    CXXSTDLIB_x86_64_pc_windows_gnu=static:-bundle=stdc++ \
    CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C link-arg=-static -C link-arg=-static-libgcc -C link-arg=-static-libstdc++" \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CXX_x86_64_unknown_linux_gnu=x86_64-linux-gnu-g++ \
    AR_x86_64_unknown_linux_gnu=x86_64-linux-gnu-ar \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
WORKDIR /src
