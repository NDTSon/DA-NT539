#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cert_dir="${script_dir}/../.tls/nt101"
mkdir -p "${cert_dir}"

if [[ ! -s "${cert_dir}/ca.key" || ! -s "${cert_dir}/ca.crt" ]]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
    -keyout "${cert_dir}/ca.key" \
    -out "${cert_dir}/ca.crt" \
    -subj "/CN=NT101 Containerlab Local CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

if [[ ! -s "${cert_dir}/server.key" || ! -s "${cert_dir}/server.crt" ]]; then
  request_file="$(mktemp)"
  extensions_file="$(mktemp)"
  trap 'rm -f "${request_file}" "${extensions_file}"' EXIT

  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "${cert_dir}/server.key" \
    -out "${request_file}" \
    -subj "/CN=nt101.test"
  printf '%s\n' \
    "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=serverAuth" \
    "subjectAltName=DNS:nt101.test" > "${extensions_file}"
  openssl x509 -req -in "${request_file}" \
    -CA "${cert_dir}/ca.crt" \
    -CAkey "${cert_dir}/ca.key" \
    -CAcreateserial \
    -out "${cert_dir}/server.crt" \
    -days 825 -sha256 \
    -extfile "${extensions_file}"
fi

chmod 600 "${cert_dir}/ca.key" "${cert_dir}/server.key"
printf 'Created/reused NT101 lab CA and HTTPS certificate in %s\n' "${cert_dir}"
