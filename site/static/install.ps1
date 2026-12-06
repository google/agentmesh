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

# Install Agent Mesh on Windows (PowerShell 5.1+ / PowerShell 7+).
# Usage:
#   irm https://google.github.io/agentmesh/install.ps1 | iex
# Optional overrides:
#   $env:AGENTMESH_INSTALL_DIR = "$HOME\bin"
#   $env:AGENTMESH_VERSION     = "v0.1.0"

$ErrorActionPreference = "Stop"

# Ensure TLS 1.2+ on Windows PowerShell 5.1 (older .NET defaults to TLS 1.0/1.1).
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "google/agentmesh"
$InstallDir = if ($env:AGENTMESH_INSTALL_DIR) {
    $env:AGENTMESH_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA "AgentMesh\bin"
}

Write-Host "Installing Agent Mesh from $Repo..."

# Detect Windows CPU architecture (honoring WOW64 PROCESSOR_ARCHITEW6432 when
# running inside 32-bit PowerShell on a 64-bit Windows host).
$RawArch = if ($env:PROCESSOR_ARCHITEW6432) {
    $env:PROCESSOR_ARCHITEW6432
} else {
    $env:PROCESSOR_ARCHITECTURE
}
$ArchName = switch ($RawArch.ToUpperInvariant()) {
    "AMD64" { "x86_64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported Windows architecture: $RawArch" }
}

# Resolve latest release tag via GitHub redirect (avoids api.github.com rate
# limits on shared NATs), falling back to the GitHub API if needed.
$Version = $env:AGENTMESH_VERSION
if (-not $Version) {
    Write-Host "Fetching latest release information..."
    try {
        $LatestReq = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
        $LatestReq.AllowAutoRedirect = $false
        $LatestReq.UserAgent = "agentmesh-installer"
        $LatestResp = $LatestReq.GetResponse()
        $Location = $LatestResp.Headers["Location"]
        $LatestResp.Close()
        if ($Location -and $Location -match '/tag/([^/?#]+)$') {
            $Version = $Matches[1]
        }
    } catch {
        # Fall back to GitHub API below.
    }
    if (-not $Version) {
        $ReleaseInfo = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "agentmesh-installer" }
        $Version = $ReleaseInfo.tag_name
    }
}
if (-not $Version -or $Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$') {
    throw "Invalid or unavailable Agent Mesh release tag: '$Version'"
}
Write-Host "Found version: $Version"

$ZipName = "agentmesh_Windows_${ArchName}.zip"
$ChecksumsUrl = "https://github.com/$Repo/releases/download/$Version/checksums.txt"
$ArchiveUrl = "https://github.com/$Repo/releases/download/$Version/$ZipName"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agentmesh-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
    $ZipPath = Join-Path $TmpDir $ZipName

    Write-Host "Downloading $ChecksumsUrl..."
    Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedHash = $null
    foreach ($line in Get-Content $ChecksumsPath) {
        if ($line -match '^([0-9a-fA-F]{64})\s+(.+)$') {
            if ($Matches[2].Trim() -eq $ZipName) {
                $ExpectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedHash) {
        throw "Archive $ZipName was not found in checksums.txt."
    }

    Write-Host "Downloading $ArchiveUrl..."
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ZipPath -UseBasicParsing

    Write-Host "Verifying SHA-256 checksum..."
    $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
        throw "SHA-256 checksum mismatch for $ZipName (expected $ExpectedHash, got $ActualHash)."
    }

    $ExtractDir = Join-Path $TmpDir "extracted"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $Binaries = @(
        "agentmesh-node.exe",
        "agentmesh-tray.exe",
        "agentmesh-one.exe",
        "agentmesh-control-plane.exe",
        "agentmesh-router.exe",
        "agentmesh-console.exe",
        "mcp-client.exe"
    )
    $Installed = @()
    foreach ($bin in $Binaries) {
        $src = Join-Path $ExtractDir $bin
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $InstallDir $bin) -Force
            $Installed += $bin
        }
    }

    # Also install agentmesh-tray.exe from its dedicated Windows archive when published.
    $TrayZipName = "agentmesh-tray_Windows_${ArchName}.zip"
    $TrayExpectedHash = $null
    foreach ($line in Get-Content $ChecksumsPath) {
        if ($line -match '^([0-9a-fA-F]{64})\s+(.+)$') {
            if ($Matches[2].Trim() -eq $TrayZipName) {
                $TrayExpectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if ($TrayExpectedHash -and ($Installed -notcontains "agentmesh-tray.exe")) {
        $TrayUrl = "https://github.com/$Repo/releases/download/$Version/$TrayZipName"
        $TrayZipPath = Join-Path $TmpDir $TrayZipName
        Write-Host "Downloading $TrayUrl..."
        Invoke-WebRequest -Uri $TrayUrl -OutFile $TrayZipPath -UseBasicParsing
        $TrayActualHash = (Get-FileHash -Path $TrayZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($TrayActualHash -ne $TrayExpectedHash) {
            throw "SHA-256 checksum mismatch for $TrayZipName (expected $TrayExpectedHash, got $TrayActualHash)."
        }
        $TrayExtractDir = Join-Path $TmpDir "extracted-tray"
        Expand-Archive -Path $TrayZipPath -DestinationPath $TrayExtractDir -Force
        $TrayBin = Join-Path $TrayExtractDir "agentmesh-tray.exe"
        if (Test-Path $TrayBin) {
            Copy-Item -Path $TrayBin -Destination (Join-Path $InstallDir "agentmesh-tray.exe") -Force
            $Installed += "agentmesh-tray.exe"
        }
    }

    if ($Installed.Count -eq 0) {
        throw "No Agent Mesh binaries found in $ZipName."
    }

    # Add install directory to user PATH idempotently.
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathParts = if ($UserPath) { $UserPath -split ";" } else { @() }
    if ($PathParts -notcontains $InstallDir) {
        $NewUserPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH."
    }

    Write-Host ""
    Write-Host "Successfully installed Agent Mesh ($Version) to $InstallDir"
    Write-Host "  Binaries: $($Installed -join ', ')"
    Write-Host ""
    Write-Host "Quick start (local LLM gateway):    agentmesh-node init --service"
    Write-Host "Launch system tray switcher:        agentmesh-tray"
    Write-Host "Wrap a coding agent:                agentmesh-node wrap -- agy"
    Write-Host "Join a private mesh:                agentmesh-node join https://bananas.sam-mesh.dev"
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
