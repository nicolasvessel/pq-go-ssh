FROM ubuntu:latest

# ==============================================================================
# Requisitos de Build / Runtime para pq-go-ssh (100% Go puro / CGO_ENABLED=0):
#   1. Go 1.26.0 instalado em /usr/local/go e presente no PATH
#   2. Dependências Go puro: github.com/cloudflare/circl v1.6.5 e
#      github.com/shurlinet/go-hqc v0.1.1
#   3. Variável de ambiente obrigatória: CGO_ENABLED=0
#   4. Ferramenta benchstat instalada em /root/go/bin e presente no PATH
# ==============================================================================

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /pq-ssh

# Dependências de sistema e utilitários de build (sem toolchain C / CGo)
RUN apt-get update --fix-missing && \
    apt-get install -y --no-install-recommends \
        bash \
        sudo \
        ca-certificates \
        wget \
        git && \
    rm -rf /var/lib/apt/lists/*

# Instalação do Go 1.26.0 (compatível com amd64 e arm64)
RUN ARCH=$(dpkg --print-architecture) && \
    wget -q "https://go.dev/dl/go1.26.0.linux-${ARCH}.tar.gz" -O /tmp/go1.26.0.tar.gz && \
    rm -rf /usr/local/go && \
    tar -C /usr/local -xzf /tmp/go1.26.0.tar.gz && \
    rm -f /tmp/go1.26.0.tar.gz

ENV GOPATH="/root/go" \
    PATH="/usr/local/go/bin:/root/go/bin:${PATH}" \
    CGO_ENABLED=0

# Instala benchstat para análise estatística de benchmarks Go
RUN go install golang.org/x/perf/cmd/benchstat@latest

RUN go version && test "$(go env CGO_ENABLED)" = "0" && command -v benchstat

# Copia o código-fonte para a imagem
COPY . .

# Garante finais de linha LF e permissão de execução no script de entrypoint
RUN sed -i 's/\r$//' ./install_and_run.sh && chmod +x ./install_and_run.sh

# Sincroniza módulos e gera/valida go.sum dentro da imagem
RUN cd /pq-ssh/x-crypto && go mod tidy && \
    cd /pq-ssh/app-teste && go mod tidy

CMD ["sh", "-c", "./install_and_run.sh \"$NAME\" \"$IPSERVER\""]
