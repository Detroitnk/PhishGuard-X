<#
.SYNOPSIS
  PhishGuard X development runner for Windows PowerShell 5.1.

.DESCRIPTION
  Runs only allowlisted development operations. It does not install services,
  scheduled tasks, administrator shells, or Docker socket access. Docker
  operations require the runner to be launched from an independent ordinary
  PowerShell window at Medium integrity or higher.

.PARAMETER Action
  Allowlisted action name. If omitted with no manifest, Status is used.

.PARAMETER ManifestFile
  JSON task manifest under tools\devrunner\requests. Mutually exclusive with Action.

.PARAMETER Approve
  Explicit approval for category B operations. Category C remains refused.

.PARAMETER NonInteractive
  Never prompt; category B without -Approve is denied.

.PARAMETER TimeoutSeconds
  0 uses the configured timeout. Otherwise 1..86400 seconds.

.PARAMETER Container
  Runner-owned container name for DockerLogs only.

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Status

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke

.EXAMPLE
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -ManifestFile .\tools\devrunner\requests\task-manifest.example.json
#>
[CmdletBinding()]
param(
    [string]$Action = "",
    [string]$ManifestFile = "",
    [switch]$Approve,
    [switch]$NonInteractive,
    [ValidateRange(0, 86400)][int]$TimeoutSeconds = 0,
    [string]$Container = ""
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

try {
    $modulePath = Join-Path $PSScriptRoot "modules\DevRunner.psm1"
    Import-Module $modulePath -Force -ErrorAction Stop -DisableNameChecking
    $exitCode = Invoke-DevRunnerCli -Action $Action -ManifestFile $ManifestFile -Approved:([bool]$Approve) -NonInteractive:$NonInteractive -TimeoutOverride $TimeoutSeconds -Container $Container
    exit $exitCode
} catch {
    Write-Error ("DevRunner failed before an operation could run: " + $_.Exception.Message)
    exit 4
}