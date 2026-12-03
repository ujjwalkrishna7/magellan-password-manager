<#
.SYNOPSIS
  Builds the release binaries and the Windows installer (dist\Magellan-Setup-<version>.exe).

.DESCRIPTION
  The version comes from the workspace Cargo.toml (single source of truth). The script refuses to
  build if the browser extension's manifest version or the CHANGELOG disagree with it.

.EXAMPLE
  .\scripts\build-installer.ps1            # test, build, package
  .\scripts\build-installer.ps1 -SkipTests # faster
  .\scripts\build-installer.ps1 -SkipBuild # package whatever is in target\release
#>
param(
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [string]$Iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

function Get-WorkspaceVersion {
    $inPkg = $false
    foreach ($line in Get-Content (Join-Path $root 'Cargo.toml')) {
        $l = $line.Trim([char]0xFEFF).Trim()
        if ($l -match '^\[(.+)\]$') { $inPkg = ($Matches[1] -eq 'workspace.package'); continue }
        if ($inPkg -and $l -match '^version\s*=\s*"([^"]+)"') { return $Matches[1] }
    }
    throw 'Could not find [workspace.package] version in Cargo.toml'
}

$version = Get-WorkspaceVersion
Write-Host "Magellan version $version"

# --- consistency checks -------------------------------------------------------------------------
$extVersion = (Get-Content (Join-Path $root 'extension\manifest.json') -Raw | ConvertFrom-Json).version
if ($extVersion -ne $version) {
    throw "extension/manifest.json is $extVersion but Cargo.toml is $version. Run scripts\bump-version.ps1 $version"
}
if (-not (Select-String -Path (Join-Path $root 'CHANGELOG.md') -Pattern ("^## \[" + [regex]::Escape($version) + "\]") -Quiet)) {
    throw "CHANGELOG.md has no '## [$version]' section. Add release notes first."
}
if (-not (Test-Path $Iscc)) {
    throw "Inno Setup compiler not found at $Iscc. Install it with: winget install JRSoftware.InnoSetup --scope user"
}

# --- build ---------------------------------------------------------------------------------------
function Invoke-Native([scriptblock]$Cmd, [string]$What) {
    # cargo writes progress and warnings to stderr; that must not abort the script, only the exit code counts.
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Cmd 2>&1 | ForEach-Object { "$_" } | Write-Host } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)" }
}

if (-not $SkipBuild) {
    if (-not $SkipTests) {
        Invoke-Native { cargo test --workspace --locked } 'tests'
    }
    Invoke-Native { cargo build --release --locked -p magellan -p magellan-host } 'release build'
}
foreach ($f in 'magellan.exe', 'magellan-host.exe') {
    if (-not (Test-Path (Join-Path $root "target\release\$f"))) { throw "target\release\$f is missing" }
}

# --- package -------------------------------------------------------------------------------------
$parts = ($version -replace '[-+].*$', '').Split('.')
while ($parts.Count -lt 4) { $parts += '0' }
$numeric = ($parts[0..3] -join '.')

& $Iscc "/DAppVersion=$version" "/DAppVersionNumeric=$numeric" "/DSourceDir=$root\target\release" (Join-Path $root 'installer\magellan.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }

$setup = Join-Path $root "dist\Magellan-Setup-$version.exe"
$hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
"$hash  Magellan-Setup-$version.exe" | Set-Content (Join-Path $root 'dist\SHA256SUMS.txt') -Encoding ascii
Write-Host ""
Write-Host "Built $setup"
Write-Host "SHA-256 $hash"
