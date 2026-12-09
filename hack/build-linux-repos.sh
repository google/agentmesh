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

# Builds GPG-signed APT (Debian/Ubuntu) and RPM/DNF (Fedora/RHEL) package
# repositories from .deb and .rpm artifacts into an output directory suitable
# for static hosting on GitHub Pages (https://google.github.io/agentmesh/).
#
# Required environment variable:
#   REPO_GPG_PRIVATE_KEY  ASCII-armored GPG private key for signing metadata
# Optional environment variable:
#   REPO_GPG_PASSPHRASE   Passphrase for REPO_GPG_PRIVATE_KEY, if encrypted
#
# Usage:
#   ./hack/build-linux-repos.sh --packages-dir DIR --out-dir site/public [--base-url https://google.github.io/agentmesh] [--require-packages]

set -euo pipefail

PACKAGES_DIR=""
OUT_DIR=""
BASE_URL="https://google.github.io/agentmesh"
REQUIRE_PACKAGES=0

while [ $# -gt 0 ]; do
    case "$1" in
        --packages-dir)
            PACKAGES_DIR="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --base-url)
            BASE_URL="${2%/}"
            shift 2
            ;;
        --require-packages)
            REQUIRE_PACKAGES=1
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [ -z "${PACKAGES_DIR}" ] || [ -z "${OUT_DIR}" ]; then
    echo "Usage: $0 --packages-dir DIR --out-dir DIR [--base-url URL] [--require-packages]" >&2
    exit 2
fi

if [ ! -d "${PACKAGES_DIR}" ]; then
    echo "Error: packages directory '${PACKAGES_DIR}' does not exist" >&2
    exit 1
fi

if [ -z "${REPO_GPG_PRIVATE_KEY:-}" ]; then
    echo "Error: REPO_GPG_PRIVATE_KEY environment variable is required to sign APT/RPM metadata" >&2
    exit 1
fi

shopt -s nullglob
DEB_FILES=("${PACKAGES_DIR}"/*.deb)
RPM_FILES=("${PACKAGES_DIR}"/*.rpm)
shopt -u nullglob

if [ ${#DEB_FILES[@]} -eq 0 ] && [ ${#RPM_FILES[@]} -eq 0 ]; then
    if [ "${REQUIRE_PACKAGES}" -eq 1 ]; then
        echo "Error: no .deb or .rpm packages found in ${PACKAGES_DIR} (--require-packages set); refusing to publish empty repositories." >&2
        exit 1
    fi
    echo "No .deb or .rpm packages found in ${PACKAGES_DIR}; nothing to publish."
    exit 0
fi

# Isolated temporary directories; cleaned up automatically on exit.
GNUPG_TMP=""
WORK_TMP=""
trap 'if [ -n "${GNUPG_TMP}" ]; then rm -rf "${GNUPG_TMP}"; fi; if [ -n "${WORK_TMP}" ]; then rm -rf "${WORK_TMP}"; fi' EXIT
GNUPG_TMP="$(mktemp -d)"
WORK_TMP="$(mktemp -d)"
chmod 700 "${GNUPG_TMP}"
printf 'allow-loopback-pinentry\n' > "${GNUPG_TMP}/gpg-agent.conf"
chmod 600 "${GNUPG_TMP}/gpg-agent.conf"
export GNUPGHOME="${GNUPG_TMP}"

printf '%s\n' "${REPO_GPG_PRIVATE_KEY}" | gpg --batch --yes --import >/dev/null 2>&1

GPG_KEY_ID="$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" {print $10; exit}')"
if [ -z "${GPG_KEY_ID}" ]; then
    echo "Error: failed to read imported GPG secret key fingerprint" >&2
    exit 1
fi

gpg_sign_args=(--batch --yes --pinentry-mode loopback --local-user "${GPG_KEY_ID}" --digest-algo SHA256)
if [ -n "${REPO_GPG_PASSPHRASE:-}" ]; then
    printf '%s' "${REPO_GPG_PASSPHRASE}" > "${GNUPG_TMP}/passphrase"
    chmod 600 "${GNUPG_TMP}/passphrase"
    gpg_sign_args+=(--passphrase-file "${GNUPG_TMP}/passphrase")
fi

mkdir -p "${OUT_DIR}"
gpg --batch --yes --armor --export "${GPG_KEY_ID}" > "${OUT_DIR}/gpg.key"

# 1. Build signed Debian/Ubuntu APT repository.
if [ ${#DEB_FILES[@]} -gt 0 ]; then
    for tool in dpkg-scanpackages apt-ftparchive gzip; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "Error: required tool '${tool}' not found (install dpkg-dev and apt-utils)" >&2
            exit 1
        fi
    done

    APT_ROOT="${OUT_DIR}/apt"
    rm -rf "${APT_ROOT}"
    mkdir -p \
        "${APT_ROOT}/pool/main/a/agentmesh" \
        "${APT_ROOT}/dists/stable/main/binary-amd64" \
        "${APT_ROOT}/dists/stable/main/binary-arm64"

    cp "${DEB_FILES[@]}" "${APT_ROOT}/pool/main/a/agentmesh/"

    for arch in amd64 arm64; do
        pkg_file="dists/stable/main/binary-${arch}/Packages"
        (cd "${APT_ROOT}" && dpkg-scanpackages --arch "${arch}" --multiversion pool/main > "${pkg_file}")
        gzip -9c "${APT_ROOT}/${pkg_file}" > "${APT_ROOT}/${pkg_file}.gz"
    done

    # Write Release outside dists/stable before moving it into place so
    # apt-ftparchive never hashes Release into itself (which breaks apt-get update).
    RELEASE_TMP="${WORK_TMP}/Release"
    (
        cd "${APT_ROOT}"
        apt-ftparchive \
            -o APT::FTPArchive::Release::Origin="Google Agent Mesh" \
            -o APT::FTPArchive::Release::Label="Agent Mesh" \
            -o APT::FTPArchive::Release::Suite="stable" \
            -o APT::FTPArchive::Release::Codename="stable" \
            -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
            -o APT::FTPArchive::Release::Components="main" \
            -o APT::FTPArchive::Release::Description="Agent Mesh signed APT repository" \
            release dists/stable > "${RELEASE_TMP}"
    )
    if awk '$3 ~ /(^|\/)(In)?Release(\.gpg)?$/ { exit 1 }' "${RELEASE_TMP}"; then
        :
    else
        echo "Error: generated APT Release file unexpectedly contains a self-hash entry" >&2
        exit 1
    fi
    mv "${RELEASE_TMP}" "${APT_ROOT}/dists/stable/Release"

    gpg "${gpg_sign_args[@]}" --clearsign -o "${APT_ROOT}/dists/stable/InRelease" "${APT_ROOT}/dists/stable/Release"
    gpg "${gpg_sign_args[@]}" --detach-sign --armor -o "${APT_ROOT}/dists/stable/Release.gpg" "${APT_ROOT}/dists/stable/Release"

    cat > "${APT_ROOT}/agentmesh.sources" <<EOF
Types: deb
URIs: ${BASE_URL}/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/agentmesh-archive-keyring.gpg
EOF

    echo "Built signed APT repository (${#DEB_FILES[@]} .deb packages) at ${APT_ROOT}"
fi

# 2. Build signed Fedora/RHEL RPM repository.
if [ ${#RPM_FILES[@]} -gt 0 ]; then
    for tool in createrepo_c rpmsign; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "Error: required tool '${tool}' not found (install createrepo-c and rpm)" >&2
            exit 1
        fi
    done

    RPM_ROOT="${OUT_DIR}/rpm"
    rm -rf "${RPM_ROOT}"
    mkdir -p "${RPM_ROOT}/packages"
    cp "${RPM_FILES[@]}" "${RPM_ROOT}/packages/"

    GPG_BIN="$(command -v gpg)"
    RPM_GPG_EXTRA_ARGS="--batch --pinentry-mode loopback"
    if [ -n "${REPO_GPG_PASSPHRASE:-}" ]; then
        RPM_GPG_EXTRA_ARGS="${RPM_GPG_EXTRA_ARGS} --passphrase-file '${GNUPG_TMP}/passphrase'"
    fi
    if ! rpmsign --define "__gpg ${GPG_BIN}" \
        --define "_gpg_name ${GPG_KEY_ID}" \
        --define "_gpg_digest_algo sha256" \
        --define "_gpg_sign_cmd_extra_args ${RPM_GPG_EXTRA_ARGS}" \
        --addsign "${RPM_ROOT}"/packages/*.rpm; then
        echo "Error: rpmsign failed to sign RPM packages" >&2
        exit 1
    fi

    createrepo_c --database "${RPM_ROOT}" >/dev/null
    gpg "${gpg_sign_args[@]}" --detach-sign --armor -o "${RPM_ROOT}/repodata/repomd.xml.asc" "${RPM_ROOT}/repodata/repomd.xml"

    cat > "${RPM_ROOT}/agentmesh.repo" <<EOF
[agentmesh]
name=Agent Mesh
baseurl=${BASE_URL}/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${BASE_URL}/gpg.key
EOF

    echo "Built signed RPM repository (${#RPM_FILES[@]} .rpm packages, gpgcheck=1) at ${RPM_ROOT}"
fi
