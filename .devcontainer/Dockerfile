FROM node:22-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates wget git gcc g++ binutils make python3 python3-pip \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --break-system-packages cmake ninja

RUN wget -qO /etc/apt/trusted.gpg.d/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
 && echo "deb http://apt.llvm.org/trixie/ llvm-toolchain-trixie-22 main" > /etc/apt/sources.list.d/llvm.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends clang-format-22 \
 && rm -rf /var/lib/apt/lists/*

RUN wget -qO- https://github.com/cppcheck-opensource/cppcheck/archive/refs/tags/2.21.1.tar.gz | tar xz \
 && cmake -S cppcheck-2.21.1 -B /tmp/b -G Ninja -DCMAKE_BUILD_TYPE=Release -DUSE_MATCHCOMPILER=ON \
 && cmake --build /tmp/b --target cppcheck \
 && cmake --install /tmp/b \
 && rm -rf cppcheck-2.21.1 /tmp/b
