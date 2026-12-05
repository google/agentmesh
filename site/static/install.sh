#!/usr/bin/env bash
set -euo pipefail

REPO="google/agentmesh"
INSTALL_DIR="${AGENTMESH_INSTALL_DIR:-${INSTALL_DIR:-/usr/local/bin}}"

echo "Installing Agent Mesh from $REPO..."

# Get OS and Arch
OS="$(uname -s)"
case "${OS}" in
    Linux*)     OS_NAME="Linux";;
    Darwin*)    OS_NAME="Darwin";;
    *)          echo "Unsupported OS: ${OS}"; exit 1;;
esac

ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64*)    ARCH_NAME="x86_64";;
    aarch64*)   ARCH_NAME="arm64";;
    arm64*)     ARCH_NAME="arm64";;
    *)          echo "Unsupported architecture: ${ARCH}"; exit 1;;
esac

# Get latest release version via GitHub redirect (avoids api.github.com rate limits)
echo "Fetching latest release information..."
VERSION=$(curl -fsSL -o /dev/null -w "%{url_effective}" "https://github.com/${REPO}/releases/latest" | sed 's|.*/||' || true)
if [ -z "$VERSION" ] || [ "$VERSION" = "releases" ] || [ "$VERSION" = "latest" ]; then
    VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=1" | grep '"tag_name":' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/' || true)
fi

if [ -z "$VERSION" ] || [ "$VERSION" = "releases" ] || [ "$VERSION" = "latest" ]; then
    echo "Error: Could not find the latest release."
    exit 1
fi

echo "Found latest version: ${VERSION}"

CHECKSUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/checksums.txt"

# Create a temporary directory
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
cd "$TMP_DIR"

echo "Downloading ${CHECKSUMS_URL}..."
if ! curl -sfL -o checksums.txt "${CHECKSUMS_URL}"; then
    echo "Error: Failed to download ${CHECKSUMS_URL}"
    exit 1
fi

# Construct download URL (matches goreleaser name template)
TAR_NAME="agentmesh_${OS_NAME}_${ARCH_NAME}.tar.gz"
EXPECTED_SUM=$(awk -v f="${TAR_NAME}" '$2 == f {print $1}' checksums.txt)
if [ -z "${EXPECTED_SUM}" ]; then
    echo "Error: archive for ${OS_NAME}_${ARCH_NAME} not found in checksums.txt"
    exit 1
fi

DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${VERSION}/${TAR_NAME}"
echo "Downloading ${DOWNLOAD_URL}..."
if ! curl -sfL -o "${TAR_NAME}" "${DOWNLOAD_URL}"; then
    echo "Error: Failed to download ${DOWNLOAD_URL}"
    exit 1
fi

echo "Verifying SHA-256 checksum..."
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SUM=$(sha256sum "${TAR_NAME}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SUM=$(shasum -a 256 "${TAR_NAME}" | awk '{print $1}')
else
    echo "Error: Neither sha256sum nor shasum is available to verify archive integrity."
    exit 1
fi
if [ "${EXPECTED_SUM}" != "${ACTUAL_SUM}" ]; then
    echo "Error: SHA-256 checksum mismatch for ${TAR_NAME} (expected ${EXPECTED_SUM}, got ${ACTUAL_SUM})"
    exit 1
fi

echo "Extracting..."
tar -xzf "${TAR_NAME}"

echo "Installing to ${INSTALL_DIR} (may require sudo)..."
INSTALLED_BINS=()
for b in agentmesh-one agentmesh-node agentmesh-tray agentmesh-control-plane agentmesh-router mcp-client agentmesh-console; do
    if [ -f "$b" ]; then
        INSTALLED_BINS+=("$b")
    fi
done

# Also install agentmesh-tray when published for this OS/arch (verifying SHA-256).
if [ ! -f "agentmesh-tray" ]; then
    TRAY_TAR="agentmesh-tray_${OS_NAME}_${ARCH_NAME}.tar.gz"
    TRAY_EXPECTED=$(awk -v f="${TRAY_TAR}" '$2 == f {print $1}' checksums.txt)
    if [ -z "${TRAY_EXPECTED}" ] && [ "${OS_NAME}" = "Darwin" ]; then
        TRAY_SUMS_URL="https://github.com/${REPO}/releases/download/${VERSION}/agentmesh-tray_Darwin_checksums.txt"
        if curl -sfL -o tray_checksums.txt "${TRAY_SUMS_URL}" 2>/dev/null; then
            TRAY_EXPECTED=$(awk -v f="${TRAY_TAR}" '$2 == f {print $1}' tray_checksums.txt)
        fi
    fi
    if [ -n "${TRAY_EXPECTED}" ] && curl -sfL -o "${TRAY_TAR}" "https://github.com/${REPO}/releases/download/${VERSION}/${TRAY_TAR}"; then
        if command -v sha256sum >/dev/null 2>&1; then
            TRAY_ACTUAL=$(sha256sum "${TRAY_TAR}" | awk '{print $1}')
        else
            TRAY_ACTUAL=$(shasum -a 256 "${TRAY_TAR}" | awk '{print $1}')
        fi
        if [ "${TRAY_EXPECTED}" = "${TRAY_ACTUAL}" ]; then
            tar -xzf "${TRAY_TAR}"
            if [ -f "agentmesh-tray" ]; then
                INSTALLED_BINS+=("agentmesh-tray")
            fi
        else
            echo "Warning: checksum mismatch for ${TRAY_TAR}; skipping desktop tray binary."
        fi
    fi
fi

if [ ${#INSTALLED_BINS[@]} -eq 0 ]; then
    echo "Error: No Agent Mesh binaries found in release archive."
    exit 1
fi

if [ -w "$INSTALL_DIR" ]; then
    mv "${INSTALLED_BINS[@]}" "$INSTALL_DIR/"
else
    sudo mv "${INSTALLED_BINS[@]}" "$INSTALL_DIR/"
fi

# Cleanup
cd - > /dev/null
rm -rf "$TMP_DIR"

echo "Successfully installed Agent Mesh (${VERSION}) to ${INSTALL_DIR}"
echo "Quick start (local LLM gateway):  agentmesh-node init --service && agentmesh-node wrap -- agy"
echo "Desktop menu bar / system tray:   agentmesh-tray"
echo "Quick start (join a mesh):        agentmesh-node join https://bananas.sam-mesh.dev"
echo "Run 'agentmesh-node --help' for all commands."
