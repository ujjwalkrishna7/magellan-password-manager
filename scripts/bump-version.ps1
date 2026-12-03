<#
.SYNOPSIS
  Sets the Magellan version everywhere it is recorded: Cargo.toml (workspace) and the extension manifest.

.EXAMPLE
  .\scripts\bump-version.ps1 0.3.0
#>
param([Parameter(Mandatory = $true)][string]$Version)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') {
    throw "'$Version' is not a semantic version like 1.2.3 or 1.2.3-rc.1"
}
# Chrome only accepts 1-4 dot-separated integers in manifest versions (no pre-release suffix).
$extVersion = $Version -replace '-.*$', ''

# Cargo.toml: only the version line inside [workspace.package]
$cargo = Join-Path $root 'Cargo.toml'
$lines = Get-Content $cargo
$inPkg = $false
$done = $false
for ($i = 0; $i -lt $lines.Count; $i++) {
    $l = $lines[$i].Trim([char]0xFEFF).Trim()
    if ($l -match '^\[(.+)\]$') { $inPkg = ($Matches[1] -eq 'workspace.package'); continue }
    if ($inPkg -and -not $done -and $l -match '^version\s*=') {
        $lines[$i] = "version = `"$Version`""
        $done = $true
    }
}
if (-not $done) { throw 'version line not found in [workspace.package]' }
Set-Content $cargo $lines -Encoding utf8

# extension/manifest.json: replace the first "version" value without reformatting the file
$mf = Join-Path $root 'extension\manifest.json'
$text = [IO.File]::ReadAllText($mf)
$new = [regex]::Replace($text, '("version"\s*:\s*")[^"]*(")', "`${1}$extVersion`${2}", 1)
[IO.File]::WriteAllText($mf, $new)

Write-Host "Version set to $Version (extension manifest: $extVersion)."
Write-Host "Next: add a '## [$Version]' section to CHANGELOG.md, run 'cargo build' to refresh Cargo.lock,"
Write-Host "      then .\scripts\build-installer.ps1"
