FROM node:24-trixie-slim AS base

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates wget git gcc g++ binutils make python3 python3-pip \
      openssl libssl-dev ccache \
 && rm -rf /var/lib/apt/lists/*

FROM base AS tools
ARG CMAKE_VERSION=4.5.1
ARG NINJA_VERSION=1.13.2
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --break-system-packages --resume-retries 10 --retries 10 --timeout 60 \
      "cmake==${CMAKE_VERSION}" "ninja==${NINJA_VERSION}"

FROM tools AS cppcheck
ARG CPPCHECK_VERSION=2.23.0
WORKDIR /tmp
RUN wget -qO- https://github.com/cppcheck-opensource/cppcheck/archive/refs/tags/${CPPCHECK_VERSION}.tar.gz | tar xz \
 && cmake -S cppcheck-${CPPCHECK_VERSION} -B b -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DUSE_MATCHCOMPILER=ON -DCMAKE_INSTALL_PREFIX=/opt/cppcheck \
 && cmake --build b --target cppcheck \
 && cmake --install b

FROM tools AS final
ARG LLVM_VERSION=23
RUN mkdir -p /etc/apt/keyrings \
 && wget -qO /etc/apt/keyrings/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
 && echo "deb [signed-by=/etc/apt/keyrings/apt.llvm.org.asc] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-${LLVM_VERSION} main" \
      > /etc/apt/sources.list.d/llvm.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      clang-${LLVM_VERSION} \
      clang-format-${LLVM_VERSION} \
      clang-tidy-${LLVM_VERSION} \
      clang-tools-${LLVM_VERSION} \
      clangd-${LLVM_VERSION} \
      lld-${LLVM_VERSION} \
      lldb-${LLVM_VERSION} \
      llvm-${LLVM_VERSION} \
      llvm-${LLVM_VERSION}-dev \
      libclang-${LLVM_VERSION}-dev \
      libclang-rt-${LLVM_VERSION}-dev \
 && rm -rf /var/lib/apt/lists/*
ENV PATH="/usr/lib/llvm-${LLVM_VERSION}/bin:${PATH}"
COPY --from=cppcheck /opt/cppcheck /opt/cppcheck
RUN ln -s /opt/cppcheck/bin/cppcheck /usr/local/bin/cppcheck \
 && printf 'int main(void) { return 0; }\n' > /tmp/smoke.c \
 && cppcheck --error-exitcode=1 /tmp/smoke.c \
 && clang -fsanitize=address,undefined -fuse-ld=lld /tmp/smoke.c -o /tmp/smoke \
 && clang-format --version \
 && rm /tmp/smoke /tmp/smoke.c
