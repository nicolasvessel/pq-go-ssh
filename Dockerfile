FROM ubuntu:latest

# ==============================================================================
# Requisitos de Build / Runtime para pq-go-ssh (liboqs v0.16.0 + liboqs-go):
# Caso este setup seja movido para outro script ou pipeline no futuro, garanta:
#   1. Toolchain C/CMake: build-essential, cmake, ninja-build, pkg-config, libssl-dev
#   2. Go 1.26.0 instalado em /usr/local/go e presente no PATH
#   3. liboqs tag 0.16.0 compilada como shared library em modo Release (-O3):
#      cmake -G Ninja -DCMAKE_BUILD_TYPE=Release \
#            -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
#            -DCMAKE_INSTALL_PREFIX=/usr/local -DCMAKE_INSTALL_LIBDIR=lib
#      seguido de `cmake --install` e `ldconfig`
#   4. Arquivo /usr/local/lib/pkgconfig/liboqs-go.pc apontando para libdir=/usr/local/lib
#      (-loqs) e includedir=/usr/local/include (Version: 0.16.0)
#   5. Variáveis de ambiente obrigatórias:
#      CGO_ENABLED=1
#      PKG_CONFIG_PATH=/usr/local/lib/pkgconfig
#      LD_LIBRARY_PATH=/usr/local/lib
#   6. Ferramenta benchstat instalada em /root/go/bin e presente no PATH
# ==============================================================================

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /pq-ssh

# Dependências de sistema, toolchain C/CMake e utilitários de build
RUN apt-get update --fix-missing && \
    apt-get install -y --no-install-recommends \
        bash \
        sudo \
        ca-certificates \
        wget \
        git \
        build-essential \
        cmake \
        ninja-build \
        pkg-config \
        libssl-dev && \
    rm -rf /var/lib/apt/lists/*

# Instalação do Go 1.26.0 (compatível com amd64 e arm64)
RUN ARCH=$(dpkg --print-architecture) && \
    wget -q "https://go.dev/dl/go1.26.0.linux-${ARCH}.tar.gz" -O /tmp/go1.26.0.tar.gz && \
    rm -rf /usr/local/go && \
    tar -C /usr/local -xzf /tmp/go1.26.0.tar.gz && \
    rm -f /tmp/go1.26.0.tar.gz

# Compilação e instalação da liboqs v0.16.0 (shared library em modo Release, -O3)
RUN git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs && \
    cmake -S /tmp/liboqs -B /tmp/liboqs/build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=ON \
        -DOQS_BUILD_ONLY_LIB=ON \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DCMAKE_INSTALL_LIBDIR=lib && \
    cmake --build /tmp/liboqs/build --parallel "$(nproc)" && \
    cmake --install /tmp/liboqs/build && \
    ldconfig && \
    rm -rf /tmp/liboqs

# Configuração do pkg-config para o binding liboqs-go
RUN mkdir -p /usr/local/lib/pkgconfig && \
    printf '%s\n' \
        'prefix=/usr/local' \
        'exec_prefix=${prefix}' \
        'libdir=${exec_prefix}/lib' \
        'includedir=${prefix}/include' \
        '' \
        'Name: liboqs-go' \
        'Description: Go bindings for liboqs' \
        'Version: 0.16.0' \
        'Libs: -L${libdir} -loqs' \
        'Cflags: -I${includedir}' \
        > /usr/local/lib/pkgconfig/liboqs-go.pc

ENV GOPATH="/root/go" \
    PATH="/usr/local/go/bin:/root/go/bin:${PATH}" \
    CGO_ENABLED=1 \
    PKG_CONFIG_PATH="/usr/local/lib/pkgconfig" \
    LD_LIBRARY_PATH="/usr/local/lib"

# Instala benchstat para análise estatística de benchmarks Go
RUN go install golang.org/x/perf/cmd/benchstat@latest

RUN go version && command -v benchstat && pkg-config --cflags --libs liboqs-go

# Copia o código-fonte para a imagem
COPY . .

# Garante finais de linha LF e permissão de execução no script de entrypoint
RUN sed -i 's/\r$//' ./install_and_run.sh && chmod +x ./install_and_run.sh

# Sincroniza módulos e gera/valida go.sum dentro da imagem
RUN cd /pq-ssh/x-crypto && go mod tidy && \
    cd /pq-ssh/app-teste && go mod tidy

CMD ["sh", "-c", "./install_and_run.sh \"$NAME\" \"$IPSERVER\""]
