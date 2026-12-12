FROM node:22-trixie-slim AS base

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates wget git gcc g++ binutils make python3 python3-pip \
 && rm -rf /var/lib/apt/lists/*

FROM base AS cppcheck
ARG CPPCHECK_VERSION=2.23.0
RUN pip install --break-system-packages "cmake==4.5.1" "ninja==1.13.2"
WORKDIR /tmp
RUN wget -qO- https://github.com/cppcheck-opensource/cppcheck/archive/refs/tags/${CPPCHECK_VERSION}.tar.gz | tar xz \
 && cmake -S cppcheck-${CPPCHECK_VERSION} -B b -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DUSE_MATCHCOMPILER=ON -DCMAKE_INSTALL_PREFIX=/opt/cppcheck \
 && cmake --build b --target cppcheck \
 && cmake --install b

FROM base AS final
RUN pip install --break-system-packages "cmake==4.5.1" "ninja==1.13.2"
RUN mkdir -p /etc/apt/keyrings \
 && wget -qO /etc/apt/keyrings/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
 && echo "deb [signed-by=/etc/apt/keyrings/apt.llvm.org.asc] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-23 main" \
      > /etc/apt/sources.list.d/llvm.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends clang-format-23 \
 && ln -s /usr/bin/clang-format-23 /usr/local/bin/clang-format \
 && rm -rf /var/lib/apt/lists/*
COPY --from=cppcheck /opt/cppcheck/ /usr/local/
