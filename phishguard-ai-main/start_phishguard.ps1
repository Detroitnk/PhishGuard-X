<#
.SYNOPSIS
  Launch PhishGuard X under standard non-Administrator Windows user privileges.

.DESCRIPTION
  When the project directory carries a Windows Low Mandatory Integrity Level label
  (for example inside a sandboxed IDE workspace), `.venv\Scripts\python.exe` inherits
  that Low label and Windows downgrades the child process even when started from an
  ordinary Medium-integrity PowerShell window. Low-integrity processes cannot open
  Docker Desktop's named pipe (`npipe:////./pipe/dockerDesktopLinuxEngine`).

  This launcher checks process and `.venv` integrity without requiring Administrator
  privileges, changing Docker pipe ACLs, or modifying NTFS labels. If `.venv` runs cleanly
  at Medium integrity it uses `.venv\Scripts\python.exe`; otherwise it uses the unlabeled
  base Python recorded in `.venv\pyvenv.cfg` while pinning `.venv\Lib\site-packages` on
  PYTHONPATH with PYTHONNOUSERSITE=1.
#>
[CmdletBinding()]
param(
    [int]$Port = 8501,
    [switch]$DryRun,
    [switch]$Headless
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$AppDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $AppDir ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvSite = Join-Path $VenvDir "Lib\site-packages"
$PyVenvCfg = Join-Path $VenvDir "pyvenv.cfg"
$AppScript = Join-Path $AppDir "app.py"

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
if ($shellIntegrity -eq "Low") {
    Write-Warning (
        "Current shell is running at Low Mandatory Level (sandbox). Streamlit will launch in ML-only " +
        "fallback mode unless started from an ordinary non-elevated Windows PowerShell terminal."
    )
}

$selectedPython = $VenvPython
$useExternalSiteEnv = $false

if (-not (Test-Path -LiteralPath $VenvPython -PathType Leaf)) {
    $useExternalSiteEnv = $true
} elseif (Test-FileHasLowIntegrity -FilePath $VenvPython) {
    $basePy = Resolve-UnlabeledBasePython
    if ($basePy) {
        $selectedPython = $basePy
        $useExternalSiteEnv = $true
    }
}

if ($useExternalSiteEnv) {
    if (-not (Test-Path -LiteralPath $selectedPython -PathType Leaf)) {
        $basePy = Resolve-UnlabeledBasePython
        if (-not $basePy) {
            throw "Could not find an unlabeled Python 3.12 interpreter. Ensure Python 3.12 is installed."
        }
        $selectedPython = $basePy
    }
    if (Test-Path -LiteralPath $VenvSite -PathType Container) {
        $env:PYTHONNOUSERSITE = "1"
        $env:PYTHONPATH = ($AppDir + [System.IO.Path]::PathSeparator + $VenvSite)
    }
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    $perUserDocker = if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA "Programs\DockerDesktop\resources\bin" } else { $null }
    if ($perUserDocker -and (Test-Path -LiteralPath (Join-Path $perUserDocker "docker.exe") -PathType Leaf)) {
        $env:PATH = $env:PATH + [System.IO.Path]::PathSeparator + $perUserDocker
    }
}

$streamlitArgs = @(
    "-m", "streamlit", "run", $AppScript,
    "--server.address", "127.0.0.1",
    "--server.port", ([string]$Port),
    "--browser.gatherUsageStats", "false"
)
if ($Headless) {
    $streamlitArgs += @("--server.headless", "true")
}

Write-Host "PhishGuard X launcher (non-admin standard user mode)"
Write-Host ("  Shell integrity : " + $shellIntegrity)
Write-Host ("  Python          : " + $selectedPython)
Write-Host ("  Pinned site     : " + ($(if ($useExternalSiteEnv) { $VenvSite } else { ".venv direct" })))
Write-Host ("  URL             : http://127.0.0.1:" + $Port)

if ($DryRun) {
    exit 0
}

Set-Location -LiteralPath $AppDir
& $selectedPython @streamlitArgs
exit $LASTEXITCODE
