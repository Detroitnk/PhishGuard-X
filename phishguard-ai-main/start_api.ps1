<#
.SYNOPSIS
  Launch the PhishGuard X Python ASGI API backend under standard non-Administrator Windows privileges.
#>
[CmdletBinding()]
param(
    [int]$Port = 8000,
    [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $AppDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvSite = Join-Path $VenvDir "Lib\site-packages"
$PyVenvCfg = Join-Path $VenvDir "pyvenv.cfg"

function Get-CurrentProcessIntegrity {
    $whoami = Join-Path $env:SystemRoot "System32\whoami.exe"
    if (-not (Test-Path -LiteralPath $whoami -PathType Leaf)) { return "Unknown" }
    try {
        $raw = & $whoami /groups 2>&1 | Out-String
        if ($raw -match "S-1-16-4096") { return "Low" }
        if ($raw -match "S-1-16-8192") { return "Medium" }
        if ($raw -match "S-1-16-12288") { return "High" }
        if ($raw -match "S-1-16-16384") { return "System" }
    } catch {}
    return "Unknown"
}

function Test-FileHasLowIntegrity {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $false }
    $icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
    if (-not (Test-Path -LiteralPath $icacls -PathType Leaf)) { return $false }
    try {
        $out = & $icacls $FilePath 2>&1 | Out-String
        return ($out -match "Low Mandatory Level|S-1-16-4096")
    } catch {
        return $false
    }
}

function Resolve-UnlabeledBasePython {
    $candidates = New-Object System.Collections.Generic.List[string]
    if (Test-Path -LiteralPath $PyVenvCfg -PathType Leaf) {
        $lines = @(Get-Content -LiteralPath $PyVenvCfg -ErrorAction SilentlyContinue)
        $baseHome = $null
        foreach ($line in $lines) {
            if ($line -match '^\s*executable\s*=\s*(.+?)\s*$') {
                $exe = $Matches[1].Trim().Trim('"')
                if ($exe) { $candidates.Add($exe) }
            } elseif ($line -match '^\s*home\s*=\s*(.+?)\s*$') {
                $baseHome = $Matches[1].Trim().Trim('"')
            }
        }
        if ($baseHome) { $candidates.Add((Join-Path $baseHome "python.exe")) }
    }
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"))
    }
    foreach ($candidate in $candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        if (-not (Test-FileHasLowIntegrity -FilePath $candidate)) {
            return $candidate
        }
    }
    return $null
}

$shellIntegrity = Get-CurrentProcessIntegrity
$selectedPython = $VenvPython
$useExternalSiteEnv = $false

if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf) -or (Test-FileHasLowIntegrity -FilePath $VenvPython)) {
    $basePy = Resolve-UnlabeledBasePython
    if ($basePy) {
        $selectedPython = $basePy
        $useExternalSiteEnv = $true
    }
}

if ($useExternalSiteEnv) {
    if (-not (Test-Path -LiteralPath $selectedPython -PathType Leaf)) {
        throw "Could not find an unlabeled Python 3.12 interpreter."
    }
    if (Test-Path -LiteralPath $VenvSite -PathType Container) {
        $env:PYTHONNOUSERSITE = "1"
        $env:PYTHONPATH = ($AppDir + [System.IO.Path]::PathSeparator + $VenvSite)
    }
} else {
    $env:PYTHONPATH = $AppDir
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    $perUserDocker = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\resources\bin" } else { $null }
    if ($perUserDocker -and (Test-Path -LiteralPath (Join-Path $perUserDocker "docker.exe") -PathType Leaf)) {
        $env:PATH = $env:PATH + [System.IO.Path]::PathSeparator + $perUserDocker
    }
}

$env:PHISHGUARD_API_HOST = "127.0.0.1"
$env:PHISHGUARD_API_PORT = [string]$Port

Write-Host "PhishGuard X API launcher (non-admin standard user mode)"
Write-Host ("  Shell integrity : " + $shellIntegrity)
Write-Host ("  Python          : " + $selectedPython)
Write-Host ("  URL             : http://127.0.0.1:" + $Port + "/api/health")

if ($DryRun) {
    exit 0
}

Set-Location -LiteralPath $AppDir
& $selectedPython -m api
exit $LASTEXITCODE
