#!/bin/bash
set -e
export CGO_ENABLED=0

# Entradas para este script:
#   $1 / NAME:     sshclient | sshserver
#   $2 / IPSERVER: endereço host:porta (ex.: 172.17.0.2:22222)
#   $3 / KEX_ALGO: (opcional) algoritmo KEX específico repassado via -kex
DOCKERNAME=$1
IPSERVER=$2
KEX_ALGO="${3:-${KEX_ALGO:-}}"

cd /pq-ssh/app-teste

KEX_FLAGS=()
if [ -n "${KEX_ALGO}" ]; then
	KEX_FLAGS=(-kex "${KEX_ALGO}")
fi

if [ "${DOCKERNAME}" = "sshclient" ]; then
	SSH_DEBUG=1 go run launch_client.go -addr "${IPSERVER}" "${KEX_FLAGS[@]}"
else
	echo "				Executando Servidor SSH. Ctrl+C para finalizar"
	SSH_DEBUG=1 go run launch_server.go -addr "${IPSERVER}" "${KEX_FLAGS[@]}"
fi
