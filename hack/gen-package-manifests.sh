#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Generates submission-ready package manager manifests for a published
# google/agentmesh release tag:
#   - In-repo Homebrew tap (Formula/agentmesh.rb)
#   - Official Homebrew/homebrew-core formula (Formula/a/agentmesh.rb)
#   - Official microsoft/winget-pkgs multi-file manifest (ManifestVersion 1.28.0)
#   - Official ScoopInstaller/Main bucket manifest (bucket/agentmesh.json)
#
# Usage:
#   ./hack/gen-package-manifests.sh v0.4.0 [--out-dir dist-manifests] [--update-in-repo]
#   ./hack/gen-package-manifests.sh v0.4.0 --checksums-file path/to/checksums.txt --source-sha256 <hex> --release-date YYYY-MM-DD --out-dir /tmp/out

set -euo pipefail

REPO="google/agentmesh"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ $# -lt 1 ]; then
    echo "Usage: $0 <version-tag> [--out-dir DIR] [--checksums-file FILE] [--source-sha256 HEX] [--release-date YYYY-MM-DD] [--update-in-repo]" >&2
    exit 2
fi

RAW_VERSION="$1"
shift
VERSION="${RAW_VERSION#v}"
TAG="v${VERSION}"

if ! [[ "${VERSION}" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)([-.][0-9A-Za-z.-]+)?$ ]]; then
    echo "Error: invalid semver version '${RAW_VERSION}'" >&2
    exit 2
fi
SEMVER_MAJOR="${BASH_REMATCH[1]}"
SEMVER_MINOR="${BASH_REMATCH[2]}"

OUT_DIR="${REPO_ROOT}/dist-manifests"
CHECKSUMS_FILE=""
SOURCE_SHA256=""
RELEASE_DATE=""
UPDATE_IN_REPO=false

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --checksums-file)
            CHECKSUMS_FILE="$2"
            shift 2
            ;;
        --source-sha256)
            SOURCE_SHA256="$2"
            shift 2
            ;;
        --release-date)
            RELEASE_DATE="$2"
            shift 2
            ;;
        --update-in-repo)
            UPDATE_IN_REPO=true
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

TMP_DIR=""
trap 'if [ -n "${TMP_DIR}" ]; then rm -rf "${TMP_DIR}"; fi' EXIT
TMP_DIR="$(mktemp -d)"

if [ -z "${CHECKSUMS_FILE}" ]; then
    CHECKSUMS_FILE="${TMP_DIR}/checksums.txt"
    echo "Downloading checksums.txt for ${TAG}..."
    curl --proto '=https' --tlsv1.2 -fsSL "https://github.com/${REPO}/releases/download/${TAG}/checksums.txt" -o "${CHECKSUMS_FILE}"
fi

if [ -z "${SOURCE_SHA256}" ]; then
    echo "Computing SHA-256 of source tarball ${TAG}.tar.gz..."
    if command -v sha256sum >/dev/null 2>&1; then
        SOURCE_SHA256="$(curl --proto '=https' --tlsv1.2 -fsSL "https://github.com/${REPO}/archive/refs/tags/${TAG}.tar.gz" | sha256sum | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        SOURCE_SHA256="$(curl --proto '=https' --tlsv1.2 -fsSL "https://github.com/${REPO}/archive/refs/tags/${TAG}.tar.gz" | shasum -a 256 | awk '{print $1}')"
    else
        echo "Error: neither sha256sum nor shasum is available" >&2
        exit 1
    fi
fi

if [ -z "${RELEASE_DATE}" ]; then
    if command -v gh >/dev/null 2>&1; then
        RELEASE_DATE="$(gh api "repos/${REPO}/releases/tags/${TAG}" --jq '.published_at[:10]' 2>/dev/null || true)"
    fi
    if [ -z "${RELEASE_DATE}" ]; then
        RELEASE_DATE="$(date -u +%Y-%m-%d)"
    fi
fi

lookup_sum() {
    local filename="$1"
    awk -v f="${filename}" '$2 == f {print tolower($1)}' "${CHECKSUMS_FILE}" | head -n 1
}

WIN_AMD64_SHA="$(lookup_sum "agentmesh_Windows_x86_64.zip")"
WIN_ARM64_SHA="$(lookup_sum "agentmesh_Windows_arm64.zip")"

if [ -z "${WIN_AMD64_SHA}" ] || [ -z "${WIN_ARM64_SHA}" ]; then
    echo "Error: missing Windows archive checksums in ${CHECKSUMS_FILE}" >&2
    exit 1
fi

# `--gateway` landed after v0.3.0 (ships in v0.4.0+).
SERVICE_RUN_LINE='    run [opt_bin/"agentmesh-node", "run", "--bind-addr", "127.0.0.1:8080"]'
if [ "${SEMVER_MAJOR}" -gt 0 ] || [ "${SEMVER_MINOR}" -ge 4 ]; then
    SERVICE_RUN_LINE='    run [opt_bin/"agentmesh-node", "run", "--gateway", "--bind-addr", "127.0.0.1:8080"]'
fi

mkdir -p \
    "${OUT_DIR}/homebrew-core/Formula/a" \
    "${OUT_DIR}/winget/manifests/g/Google/AgentMesh/${VERSION}" \
    "${OUT_DIR}/scoop/bucket"

# 1. Official Homebrew/homebrew-core formula (strict brew audit --strict --new style).
cat > "${OUT_DIR}/homebrew-core/Formula/a/agentmesh.rb" <<EOF
class Agentmesh < Formula
  desc "Zero-trust local LLM gateway and P2P mesh for AI agents"
  homepage "https://google.github.io/agentmesh/"
  url "https://github.com/google/agentmesh/archive/refs/tags/${TAG}.tar.gz"
  sha256 "${SOURCE_SHA256}"
  license "Apache-2.0"
  head "https://github.com/google/agentmesh.git", branch: "main"

  depends_on "go" => :build

  def install
    ver = build.head? ? "devel" : "v#{version}"
    ldflags = %W[
      -s -w
      -X github.com/google/agentmesh/internal/version.Version=#{ver}
    ]

    %w[
      agentmesh-node
      agentmesh-one
    ].each do |cmd|
      next unless File.directory?("cmd/#{cmd}")

      ENV["CGO_ENABLED"] = "0"
      system "go", "build", *std_go_args(output: bin/cmd, ldflags:), "./cmd/#{cmd}"
    end

    if File.directory?("cmd/agentmesh-tray")
      ENV["CGO_ENABLED"] = OS.mac? ? "1" : "0"
      system "go", "build", *std_go_args(output: bin/"agentmesh-tray", ldflags:), "./cmd/agentmesh-tray"
    end

    if File.exist?("agents/plugin.json")
      (pkgshare/"plugin").install "agents/plugin.json", "agents/mcp.json",
                                 "agents/mcp_config.json", "agents/gemini-extension.json",
                                 "agents/.mcp.json"
      (pkgshare/"plugin/.claude-plugin").install "agents/.claude-plugin/plugin.json"
      (pkgshare/"plugin/skills/agentmesh").install "agents/skills/agentmesh/SKILL.md"
    end
  end

  service do
${SERVICE_RUN_LINE}
    keep_alive true
    log_path var/"log/agentmesh-node.log"
    error_log_path var/"log/agentmesh-node.log"
  end

  test do
    assert_match "v#{version}", shell_output("#{bin}/agentmesh-node --version") unless build.head?

    port = free_port
    pid = spawn bin/"agentmesh-one",
                "--bind-address", "127.0.0.1",
                "--port", port.to_s,
                "--data-dir", testpath/"data",
                "--no-join-token",
                "--enroll-qr=false"
    output = shell_output("curl -fsS --retry 15 --retry-delay 1 --retry-connrefused http://127.0.0.1:#{port}/healthz")
    assert_match '"status":"ok"', output
  ensure
    if pid
      begin
        Process.kill("TERM", pid)
        Process.wait(pid)
      rescue Errno::ESRCH, Errno::ECHILD
        # Process already exited or was already reaped.
      end
    end
  end
end
EOF

# Optionally update in-repo Formula/agentmesh.rb in place (preserves caveats block; portable across GNU and BSD sed).
if [ "${UPDATE_IN_REPO}" = "true" ]; then
    sed -E \
        -e "s|^  url \"https://github.com/google/agentmesh/archive/refs/tags/v[^\"]+\.tar\.gz\"$|  url \"https://github.com/google/agentmesh/archive/refs/tags/${TAG}.tar.gz\"|" \
        -e "s|^  sha256 \"[0-9a-fA-F]{64}\"$|  sha256 \"${SOURCE_SHA256}\"|" \
        -e "s|^    run \[opt_bin/\"agentmesh-node\", .*\]$|${SERVICE_RUN_LINE}|" \
        "${REPO_ROOT}/Formula/agentmesh.rb" > "${TMP_DIR}/agentmesh.rb"
    mv "${TMP_DIR}/agentmesh.rb" "${REPO_ROOT}/Formula/agentmesh.rb"
fi

# 2. Official microsoft/winget-pkgs multi-file manifest (ManifestVersion 1.28.0).
WINGET_DIR="${OUT_DIR}/winget/manifests/g/Google/AgentMesh/${VERSION}"
WIN_AMD64_SHA_UPPER="$(printf '%s' "${WIN_AMD64_SHA}" | tr '[:lower:]' '[:upper:]')"
WIN_ARM64_SHA_UPPER="$(printf '%s' "${WIN_ARM64_SHA}" | tr '[:lower:]' '[:upper:]')"

cat > "${WINGET_DIR}/Google.AgentMesh.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.version.1.28.0.schema.json

PackageIdentifier: Google.AgentMesh
PackageVersion: ${VERSION}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.28.0
EOF

cat > "${WINGET_DIR}/Google.AgentMesh.installer.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.installer.1.28.0.schema.json

PackageIdentifier: Google.AgentMesh
PackageVersion: ${VERSION}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: agentmesh-node.exe
  PortableCommandAlias: agentmesh-node
- RelativeFilePath: agentmesh-one.exe
  PortableCommandAlias: agentmesh-one
UpgradeBehavior: install
ReleaseDate: ${RELEASE_DATE}
Installers:
- Architecture: x64
  InstallerUrl: https://github.com/${REPO}/releases/download/${TAG}/agentmesh_Windows_x86_64.zip
  InstallerSha256: ${WIN_AMD64_SHA_UPPER}
- Architecture: arm64
  InstallerUrl: https://github.com/${REPO}/releases/download/${TAG}/agentmesh_Windows_arm64.zip
  InstallerSha256: ${WIN_ARM64_SHA_UPPER}
ManifestType: installer
ManifestVersion: 1.28.0
EOF

cat > "${WINGET_DIR}/Google.AgentMesh.locale.en-US.yaml" <<EOF
# yaml-language-server: \$schema=https://aka.ms/winget-manifest.defaultLocale.1.28.0.schema.json

PackageIdentifier: Google.AgentMesh
PackageVersion: ${VERSION}
PackageLocale: en-US
Publisher: Google LLC
PublisherUrl: https://github.com/google/agentmesh
PublisherSupportUrl: https://github.com/google/agentmesh/issues
PackageName: Agent Mesh
PackageUrl: https://google.github.io/agentmesh/
License: Apache-2.0
LicenseUrl: https://github.com/google/agentmesh/blob/main/LICENSE
Copyright: Copyright (c) 2026 Google LLC
ShortDescription: Zero-trust local LLM gateway and P2P mesh for AI agents
Description: Agent Mesh provides a local-first multi-protocol LLM gateway for coding agents and an authenticated peer-to-peer network for discovering and calling remote MCP tools, A2A agents, and inference models across laptops, clusters, and phones.
Moniker: agentmesh
Tags:
- agent
- ai
- llm-gateway
- mcp
- p2p
- zero-trust
ReleaseNotesUrl: https://github.com/${REPO}/releases/tag/${TAG}
ManifestType: defaultLocale
ManifestVersion: 1.28.0
EOF

# 3. Official ScoopInstaller/Main bucket manifest (non-GUI CLI tools; auto-updated by Scoop Excavator).
cat > "${OUT_DIR}/scoop/bucket/agentmesh.json" <<EOF
{
    "version": "${VERSION}",
    "description": "Zero-trust local LLM gateway and P2P mesh for AI agents",
    "homepage": "https://google.github.io/agentmesh/",
    "license": "Apache-2.0",
    "architecture": {
        "64bit": {
            "url": "https://github.com/${REPO}/releases/download/${TAG}/agentmesh_Windows_x86_64.zip",
            "hash": "${WIN_AMD64_SHA}"
        },
        "arm64": {
            "url": "https://github.com/${REPO}/releases/download/${TAG}/agentmesh_Windows_arm64.zip",
            "hash": "${WIN_ARM64_SHA}"
        }
    },
    "bin": [
        "agentmesh-node.exe",
        "agentmesh-one.exe"
    ],
    "checkver": {
        "github": "https://github.com/${REPO}"
    },
    "autoupdate": {
        "architecture": {
            "64bit": {
                "url": "https://github.com/${REPO}/releases/download/v\$version/agentmesh_Windows_x86_64.zip"
            },
            "arm64": {
                "url": "https://github.com/${REPO}/releases/download/v\$version/agentmesh_Windows_arm64.zip"
            }
        },
        "hash": {
            "url": "\$baseurl/checksums.txt"
        }
    }
}
EOF

echo "Generated package manifests for ${TAG} in ${OUT_DIR}:"
echo "  Homebrew Core: ${OUT_DIR}/homebrew-core/Formula/a/agentmesh.rb"
echo "  Winget:        ${WINGET_DIR}/"
echo "  Scoop:         ${OUT_DIR}/scoop/bucket/agentmesh.json"

if [ "${UPDATE_IN_REPO}" = "true" ]; then
    mkdir -p "${REPO_ROOT}/bucket"
    cp "${OUT_DIR}/scoop/bucket/agentmesh.json" "${REPO_ROOT}/bucket/agentmesh.json"
fi
