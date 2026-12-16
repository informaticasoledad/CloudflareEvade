#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${1:-TechnitiumDNS}"
IMAGE_FALLBACK="technitium/dns-server:latest"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

mkdir -p refs

if docker ps --format '{{.Names}}' | grep -qx "$CONTAINER"; then
    echo "==> Extrayendo librerías desde el contenedor en ejecución: $CONTAINER"
    docker cp "$CONTAINER":/opt/technitium/dns/DnsServerCore.ApplicationCommon.dll refs/
    docker cp "$CONTAINER":/opt/technitium/dns/TechnitiumLibrary.dll refs/
    docker cp "$CONTAINER":/opt/technitium/dns/TechnitiumLibrary.Net.dll refs/
    NET_VER=$(docker exec "$CONTAINER" dotnet --list-runtimes | grep -oE 'Microsoft\.NETCore\.App [0-9]+' | head -n1 | awk '{print $2}')
else
    echo "==> Contenedor '$CONTAINER' no está en ejecución. Extrayendo desde $IMAGE_FALLBACK..."
    TMP_ID=$(docker create "$IMAGE_FALLBACK")
    trap 'docker rm -f "$TMP_ID" >/dev/null 2>&1 || true' EXIT
    docker cp "$TMP_ID":/opt/technitium/dns/DnsServerCore.ApplicationCommon.dll refs/
    docker cp "$TMP_ID":/opt/technitium/dns/TechnitiumLibrary.dll refs/
    docker cp "$TMP_ID":/opt/technitium/dns/TechnitiumLibrary.Net.dll refs/
    NET_VER=$(docker run --rm --entrypoint dotnet "$IMAGE_FALLBACK" --list-runtimes | grep -oE 'Microsoft\.NETCore\.App [0-9]+' | head -n1 | awk '{print $2}')
fi

if [[ -z "${NET_VER:-}" ]]; then
    echo "Error: no se pudo detectar la versión de .NET de Technitium." >&2
    exit 1
fi

echo "==> Versión de .NET detectada: net${NET_VER}.0"

rm -rf bin obj out CloudflareEvadeApp.zip

echo "==> Compilando CloudflareEvadeApp con mcr.microsoft.com/dotnet/sdk:${NET_VER}.0..."
docker run --rm \
    -v "$SCRIPT_DIR":/src \
    -w /src \
    "mcr.microsoft.com/dotnet/sdk:${NET_VER}.0" \
    dotnet build -c Release -p:TargetFramework="net${NET_VER}.0" -o /src/out

echo "==> Empaquetando CloudflareEvadeApp.zip..."
if command -v zip >/dev/null 2>&1; then
    zip -j CloudflareEvadeApp.zip \
        out/CloudflareEvadeApp.dll \
        out/CloudflareEvadeApp.deps.json \
        out/dnsApp.config
else
    python3 -c '
import zipfile
with zipfile.ZipFile("CloudflareEvadeApp.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for f in ("out/CloudflareEvadeApp.dll", "out/CloudflareEvadeApp.deps.json", "out/dnsApp.config"):
        z.write(f, f.split("/")[-1])
'
fi

echo "==> Paquete listo: $SCRIPT_DIR/CloudflareEvadeApp.zip"
