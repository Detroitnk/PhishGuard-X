<#
.SYNOPSIS
  Offline acceptance tests for the PhishGuard X development runner.
.DESCRIPTION
  Run this file with Windows PowerShell 5.1. Tests use mocks for system-changing
  operations; the only real child processes are short timeout/exit-code checks.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"
$moduleRoot = Split-Path -Parent $PSScriptRoot
$modulePath = Join-Path $moduleRoot "modules\DevRunner.psm1"
$scriptPath = Join-Path $moduleRoot "PhishGuard-X-DevRunner.ps1"
Import-Module $modulePath -Force -DisableNameChecking

$script:Total = 0
$script:Passed = 0
$script:Failures = New-Object System.Collections.ArrayList

function Write-TestResult {
    param([string]$Name, [bool]$Passed, [string]$Message = "")
    $script:Total++
    if ($Passed) {
        $script:Passed++
        Write-Host ("PASS  " + $Name)
    } else {
        [void]$script:Failures.Add($Name + ": " + $Message)
        Write-Host ("FAIL  " + $Name + " - " + $Message)
    }
}

function Invoke-Test {
    param([string]$Name, [scriptblock]$Body)
    try { & $Body; Write-TestResult -Name $Name -Passed $true } catch { Write-TestResult -Name $Name -Passed $false -Message $_.Exception.Message }
}

function Assert-True {
    param([bool]$Condition, [string]$Message = "condition was false")
    if (-not $Condition) { throw $Message }
}

function Assert-False {
    param([bool]$Condition, [string]$Message = "condition was true")
    if ($Condition) { throw $Message }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message = "values differ")
    if ($Expected -ne $Actual) { throw ("$Message; expected [" + $Expected + "] actual [" + $Actual + "]") }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Pattern = "")
    $threw = $false
    try { & $Action } catch {
        $threw = $true
        if (-not [string]::IsNullOrWhiteSpace($Pattern) -and $_.Exception.Message -notmatch $Pattern) { throw ("Wrong exception: " + $_.Exception.Message) }
    }
    if (-not $threw) { throw "Expected an exception." }
}

function New-MockResult {
    param([int]$ExitCode = 0, [string]$StdOut = "", [string]$StdErr = "", [bool]$TimedOut = $false)
    return [pscustomobject]@{ ExitCode = $ExitCode; TimedOut = $TimedOut; StdOut = $StdOut; StdErr = $StdErr; DurationMs = 1; Started = $true }
}

function New-MockExecutor {
    param([scriptblock]$Handler)
    $state = [pscustomobject]@{ Calls = New-Object System.Collections.ArrayList }
    $executor = {
        param($Spec)
        [void]$state.Calls.Add($Spec)
        & $Handler $Spec
    }.GetNewClosure()
    return [pscustomobject]@{ Executor = $executor; State = $state }
}

$config = Get-DevRunnerConfig
$registry = Get-DevRunnerOperationRegistry
$tempRoot = Join-Path $PSScriptRoot ".tmp"
if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
[void](New-Item -ItemType Directory -Path $tempRoot -Force)
$reportDir = Join-Path $tempRoot "reports"
$logDir = Join-Path $tempRoot "logs"
[void](New-Item -ItemType Directory -Path $reportDir -Force)
[void](New-Item -ItemType Directory -Path $logDir -Force)

function Invoke-Op {
    param([string]$Action, [scriptblock]$Executor = $null, [bool]$Approved = $false, [string]$IntegrityLevel = "Medium", [string]$Container = "")
    return Invoke-DevRunnerOperation -Action $Action -Config $config -Registry $registry -Approved:$Approved -NonInteractive -IntegrityLevel $IntegrityLevel -Container $Container -ProcessExecutor $Executor -ReportDirectory $reportDir -LogDirectory $logDir 6>$null
}

Invoke-Test "PowerShell 5.1 and parser compatibility" {
    Assert-Equal 5 $PSVersionTable.PSVersion.Major "not Windows PowerShell 5.1"
    Assert-Equal "Desktop" $PSVersionTable.PSEdition "not Desktop edition"
    foreach ($file in @($modulePath, $scriptPath)) {
        $tokens = $null; $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        Assert-Equal 0 $errors.Count ("parser errors in " + $file)
    }
}

Invoke-Test "Fixed virtual-environment Python and project paths" {
    Assert-True ($config.PythonPath -like "*\.venv\Scripts\python.exe") "unexpected Python path"
    Assert-True (Test-Path -LiteralPath $config.PythonPath -PathType Leaf) "venv Python missing"
    Assert-True (Test-Path -LiteralPath (Join-Path $config.AppRoot "tests") -PathType Container) "tests directory missing"
    Assert-True (Test-DevRunnerPathInside -Path $config.AppRoot -Root $config.ProjectRoot) "app not inside root"
    $venvIsLow = Test-DevRunnerFileHasLowIntegrity -FilePath $config.PythonPath
    $installMock = New-MockExecutor { param($Spec) New-MockResult -StdOut "mock pip" }
    $installOut = Invoke-Op "InstallRequirements" $installMock.Executor -Approved $true
    Assert-Equal 0 $installOut.ExitCode "InstallRequirements failed"
    Assert-Equal $config.PythonPath $installMock.State.Calls[0].FilePath "InstallRequirements did not use venv Python"
    Assert-True (@($installMock.State.Calls[0].ArgumentList) -contains "pip") "InstallRequirements command shape changed"
    foreach ($case in @(
        @{ Action = "Train"; Needle = "train.py" },
        @{ Action = "Streamlit"; Needle = "streamlit" }
    )) {
        $pythonMock = New-MockExecutor { param($Spec) New-MockResult -StdOut "mock python" }
        $pythonOut = Invoke-Op $case.Action $pythonMock.Executor -Approved $true
        Assert-Equal 0 $pythonOut.ExitCode ($case.Action + " failed")
        if ($venvIsLow) {
            Assert-True ($pythonMock.State.Calls[0].FilePath -ne $config.PythonPath) ($case.Action + " must avoid Low-labeled venv Python")
            Assert-Equal "1" $pythonMock.State.Calls[0].Environment.PYTHONNOUSERSITE ($case.Action + " must isolate user site-packages")
            Assert-True ($pythonMock.State.Calls[0].Environment.PYTHONPATH -like "*\.venv\Lib\site-packages*") ($case.Action + " must pin .venv site-packages")
        } else {
            Assert-Equal $config.PythonPath $pythonMock.State.Calls[0].FilePath ($case.Action + " did not use venv Python")
        }
        Assert-True (@($pythonMock.State.Calls[0].ArgumentList) -contains $case.Needle) ($case.Action + " command shape changed")
        if ($case.Action -eq "Streamlit" -and (Test-Path -LiteralPath $config.DockerPath -PathType Leaf)) {
            Assert-Equal $config.DockerPath $pythonMock.State.Calls[0].Environment.PHISHGUARD_OBSCURA_DOCKER "Streamlit did not receive validated Docker path"
        }
    }
}

Invoke-Test "Working-directory escape is rejected" {
    Assert-True (Test-DevRunnerPathInside -Path $config.ProjectRoot -Root $config.ProjectRoot) "root should be allowed"
    Assert-False (Test-DevRunnerPathInside -Path "C:\Windows" -Root $config.ProjectRoot) "Windows should be outside"
    Assert-Throws { Assert-DevRunnerPathInside -Path "C:\Windows\win.ini" -Root $config.ProjectRoot -Label "test" } "outside"
    Assert-Throws { Resolve-DevRunnerOperation -Action "..\..\Windows" -Registry $registry } "Unknown"
}

Invoke-Test "Approval categories and denial" {
    $auto = Resolve-DevRunnerOperation -Action Status -Registry $registry
    $b = Resolve-DevRunnerOperation -Action Train -Registry $registry
    $c = Resolve-DevRunnerOperation -Action DockerPrivileged -Registry $registry
    $autoResult = Get-DevRunnerApproval -Operation $auto -NonInteractive
    Assert-Equal "NotRequired" $autoResult.Status
    $denied = Get-DevRunnerApproval -Operation $b -NonInteractive
    Assert-False $denied.Allowed "B should be denied noninteractively"
    $approved = Get-DevRunnerApproval -Operation $b -Approved $true -NonInteractive
    Assert-Equal "ApprovedBySwitch" $approved.Status
    $interactive = Get-DevRunnerApproval -Operation $b -Prompt { param($op) "yes" }
    Assert-Equal "ApprovedInteractively" $interactive.Status
    $manual = Get-DevRunnerApproval -Operation $c -Approved $true -NonInteractive
    Assert-False $manual.Allowed "C must never be approved"
    Assert-Equal "ManualOnly" $manual.Status
}

Invoke-Test "Process timeout and exit-code preservation" {
    $ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $timeout = Invoke-DevRunnerProcess -FilePath $ps -ArgumentList @("-NoProfile", "-Command", "Start-Sleep -Seconds 5") -WorkingDirectory $config.ProjectRoot -TimeoutSeconds 1
    Assert-True $timeout.TimedOut "process did not time out"
    Assert-Equal 124 $timeout.ExitCode "timeout exit code"
    $exit = Invoke-DevRunnerProcess -FilePath $ps -ArgumentList @("-NoProfile", "-Command", "exit 7") -WorkingDirectory $config.ProjectRoot -TimeoutSeconds 10
    Assert-Equal 7 $exit.ExitCode "exit code was not preserved"
}

Invoke-Test "Output cap and secret redaction" {
    $large = ("x" * 5000)
    $limited = Limit-DevRunnerText -Text $large -MaxBytes 512
    Assert-True ($limited.Length -lt $large.Length) "output was not truncated"
    Assert-True ($limited -match "TRUNCATED") "truncation marker missing"
    $redacted = Protect-DevRunnerText "token=abc123 password=hunter2 Authorization: Bearer eyJhbGciOi Authorization: Basic dXNlcjpwYXNz --password=zzz999"
    Assert-False ($redacted -match "abc123") "token leaked"
    Assert-False ($redacted -match "hunter2") "password leaked"
    Assert-False ($redacted -match "eyJhbGciOi") "bearer token leaked"
    Assert-False ($redacted -match "dXNlcjpwYXNz") "basic token leaked"
    Assert-False ($redacted -match "zzz999") "flag password leaked"
}

Invoke-Test "Status action and structured report" {
    $outcome = Invoke-Op Status
    Assert-Equal 0 $outcome.ExitCode
    Assert-True (-not [string]::IsNullOrWhiteSpace($outcome.ReportPath)) "report path missing"
    Assert-True (Test-Path -LiteralPath $outcome.ReportPath -PathType Leaf) "report file missing"
    $report = ([System.IO.File]::ReadAllText($outcome.ReportPath)) | ConvertFrom-Json
    Assert-Equal "Status" $report.operation
    Assert-Equal "A" $report.commandCategory
    Assert-Equal "NotRequired" $report.approvalStatus
    Assert-Equal 0 $report.exitCode
    Assert-Equal "Success" $report.resultStatus
    Assert-True (-not [string]::IsNullOrWhiteSpace($report.user)) "user missing"
    Assert-Equal "Medium" $report.integrityLevel
    Assert-True ($report.stdout -match "Project root") "stdout missing"
    Assert-True ($report.executionDurationMs -ge 0) "duration missing"
}

Invoke-Test "Unknown action and category C are rejected without execution" {
    $calls = [pscustomobject]@{ Count = 0 }
    $mock = New-MockExecutor { param($Spec) $calls.Count++; New-MockResult -StdOut "should not run" }
    $unknown = Invoke-Op "NotARealAction" $mock.Executor
    Assert-Equal 4 $unknown.ExitCode
    foreach ($cName in @("DockerPrivileged", "DockerHostNetwork", "DockerSocketMount", "DeleteProject", "GitResetHard", "GitPushForce", "SecurityModify", "AdminShell")) {
        $manual = Invoke-Op $cName $mock.Executor -Approved $true
        Assert-Equal 3 $manual.ExitCode ($cName + " was not refused")
    }
    Assert-Equal 0 $calls.Count "category C or unknown action executed a process"
}

Invoke-Test "Docker action is blocked at Low integrity" {
    $mock = New-MockExecutor { param($Spec) New-MockResult -StdOut "must not run" }
    $outcome = Invoke-Op DockerCheck $mock.Executor -IntegrityLevel "Low"
    Assert-Equal 2 $outcome.ExitCode
    Assert-Equal 0 $mock.State.Calls.Count "Docker was contacted at Low integrity"
}

Invoke-Test "Docker unavailable is reported as Blocked" {
    $mock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList[0] -eq "version") { return New-MockResult -ExitCode 1 -StdOut "Client:`n Version: 29.8.2`n" -StdErr "permission denied while trying to connect" }
        return New-MockResult -ExitCode 1 -StdErr "permission denied while trying to connect"
    }
    $outcome = Invoke-Op DockerCheck $mock.Executor -IntegrityLevel "Medium"
    Assert-Equal 2 $outcome.ExitCode
    Assert-Equal "Blocked" $outcome.ResultStatus
    Assert-True ($mock.State.Calls.Count -ge 2) "expected Docker probes"
}

Invoke-Test "Docker client and server detection succeeds with mock output" {
    $mock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList[0] -eq "version") { return New-MockResult -StdOut "Client:`n Version: 29.8.2`n`nServer:`n Engine: 29.8.2" }
        if ($Spec.ArgumentList[0] -eq "info") { return New-MockResult -StdOut "Server Version: 29.8.2" }
        return New-MockResult -StdOut "read-only mock"
    }
    $outcome = Invoke-Op DockerCheck $mock.Executor -IntegrityLevel "Medium"
    Assert-Equal 0 $outcome.ExitCode
    Assert-Equal "Success" $outcome.ResultStatus
    Assert-Equal 5 $mock.State.Calls.Count
}

Invoke-Test "DockerLogs accepts only runner-owned containers" {
    Assert-Throws { Assert-DevRunnerContainerName -Name "Hi.Events" -Config $config } "protected"
    Assert-Throws { Assert-DevRunnerContainerName -Name "Redis" -Config $config } "protected"
    Assert-Throws { Assert-DevRunnerContainerName -Name "PostgreSQL" -Config $config } "protected"
    Assert-Throws { Assert-DevRunnerContainerName -Name "some-other-container" -Config $config } "runner-owned"
    $valid = Assert-DevRunnerContainerName -Name "phishguard-obscura-abc123" -Config $config
    Assert-Equal "phishguard-obscura-abc123" $valid
    $mock = New-MockExecutor { param($Spec) New-MockResult -StdOut "log line" }
    $outcome = Invoke-Op DockerLogs $mock.Executor -Container "phishguard-obscura-abc123"
    Assert-Equal 0 $outcome.ExitCode
    Assert-Equal "logs" $mock.State.Calls[0].ArgumentList[0]
    Assert-Equal "phishguard-obscura-abc123" $mock.State.Calls[0].ArgumentList[$mock.State.Calls[0].ArgumentList.Count - 1]
    $before = $mock.State.Calls.Count
    $blocked = Invoke-Op DockerLogs $mock.Executor -Container "Hi.Events"
    Assert-Equal 4 $blocked.ExitCode
    Assert-Equal $before $mock.State.Calls.Count "protected container was contacted"
}

Invoke-Test "Obscura image verification and pinned pull" {
    $digest = $config.Docker.IndexDigest
    $image = [pscustomobject]@{ Architecture = "amd64"; Os = "linux"; RepoDigests = @($config.Docker.Image + "@" + $digest) }
    $check = Test-DevRunnerObscuraImage -Image $image -Docker $config.Docker
    Assert-True $check.Verified "valid digest was rejected"
    $bad = [pscustomobject]@{ Architecture = "arm64"; Os = "linux"; RepoDigests = @($config.Docker.Image + "@" + $digest) }
    $badCheck = Test-DevRunnerObscuraImage -Image $bad -Docker $config.Docker
    Assert-False $badCheck.Verified "wrong architecture was accepted"
    $imageJson = $image | ConvertTo-Json -Compress
    $mock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList[0] -eq "image") { return New-MockResult -StdOut $imageJson }
        return New-MockResult -StdOut "ok"
    }
    $outcome = Invoke-Op ObscuraPull $mock.Executor -Approved $true
    Assert-Equal 0 $outcome.ExitCode
    Assert-Equal "ApprovedBySwitch" $outcome.ApprovalStatus
    Assert-Equal 4 $mock.State.Calls.Count
    Assert-Equal "pull" $mock.State.Calls[0].ArgumentList[0]
    Assert-Equal ($config.Docker.Image + "@" + $digest) $mock.State.Calls[0].ArgumentList[1]
    Assert-Equal "image" $mock.State.Calls[3].ArgumentList[0]
    $inspectMock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList[0] -eq "image") { return New-MockResult -StdOut $imageJson }
        return New-MockResult -StdOut "ok"
    }
    $inspectOutcome = Invoke-Op ObscuraInspect $inspectMock.Executor
    Assert-Equal 0 $inspectOutcome.ExitCode
    Assert-Equal 1 $inspectMock.State.Calls.Count
    Assert-Equal "image" $inspectMock.State.Calls[0].ArgumentList[0]
    Assert-Equal "inspect" $inspectMock.State.Calls[0].ArgumentList[1]
}

Invoke-Test "BrowserSmoke verifies image before running controlled harness" {
    $image = [pscustomobject]@{ Architecture = "amd64"; Os = "linux"; RepoDigests = @($config.Docker.Image + "@" + $config.Docker.IndexDigest) }
    $imageJson = $image | ConvertTo-Json -Compress
    $mock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList[0] -eq "image") { return New-MockResult -StdOut $imageJson }
        return New-MockResult -StdOut "seven controlled cases passed"
    }
    $outcome = Invoke-Op BrowserSmoke $mock.Executor -Approved $true
    Assert-Equal 0 $outcome.ExitCode
    Assert-Equal 2 $mock.State.Calls.Count
    Assert-Equal "tests/manual_browser_smoke.py" $mock.State.Calls[1].ArgumentList[0]
    Assert-True ($mock.State.Calls[1].FilePath -ne $config.PythonPath) "BrowserSmoke must not launch the Low-labeled venv Python"
    Assert-Equal "python.exe" (Split-Path -Leaf $mock.State.Calls[1].FilePath) "BrowserSmoke should use a Python executable"
    Assert-False ($mock.State.Calls[1].FilePath.StartsWith($config.ProjectRoot + "\", [System.StringComparison]::OrdinalIgnoreCase)) "smoke Python must be outside the project tree"
    Assert-Equal $config.DockerPath $mock.State.Calls[1].Environment.PHISHGUARD_OBSCURA_DOCKER "validated Docker path not passed to harness"
    Assert-False $mock.State.Calls[1].Environment.ContainsKey("PATH") "harness should not rely on a PATH override"
}

Invoke-Test "Git read-only actions and no-repository handling" {
    $mock = New-MockExecutor {
        param($Spec)
        if ($Spec.ArgumentList -contains "rev-parse") { return New-MockResult -StdOut $config.ProjectRoot }
        if ($Spec.ArgumentList -contains "status") { return New-MockResult -StdOut "" }
        if ($Spec.ArgumentList -contains "pull") { return New-MockResult -StdOut "Already up to date." }
        return New-MockResult -StdOut "mock git output"
    }
    $status = Invoke-Op GitStatus $mock.Executor
    Assert-Equal 0 $status.ExitCode
    $pull = Invoke-Op GitPull $mock.Executor -Approved $true
    Assert-Equal 0 $pull.ExitCode
    Assert-Equal 5 $mock.State.Calls.Count
    foreach ($case in @(
        @{ Action = "GitStatus"; Needle = "status"; Approved = $false },
        @{ Action = "GitDiff"; Needle = "diff"; Approved = $false },
        @{ Action = "GitLog"; Needle = "log"; Approved = $false },
        @{ Action = "GitBranch"; Needle = "branch"; Approved = $false },
        @{ Action = "GitFetch"; Needle = "fetch"; Approved = $true },
        @{ Action = "GitPull"; Needle = "pull"; Approved = $true }
    )) {
        $caseMock = New-MockExecutor {
            param($Spec)
            if ($Spec.ArgumentList -contains "rev-parse") { return New-MockResult -StdOut $config.ProjectRoot }
            if ($Spec.ArgumentList -contains "status") { return New-MockResult -StdOut "" }
            return New-MockResult -StdOut "mock git output"
        }
        $caseOut = Invoke-Op $case.Action $caseMock.Executor -Approved $case.Approved
        Assert-Equal 0 $caseOut.ExitCode ($case.Action + " failed")
        $lastCall = $caseMock.State.Calls[$caseMock.State.Calls.Count - 1]
        Assert-True (@($lastCall.ArgumentList) -contains $case.Needle) ($case.Action + " command shape changed")
    }
    $missing = New-MockExecutor { param($Spec) New-MockResult -ExitCode 128 -StdErr "not a git repository" }
    $blocked = Invoke-Op GitStatus $missing.Executor
    Assert-Equal 2 $blocked.ExitCode
}

Invoke-Test "Manifest validation rejects duplicates, category C, unknown fields, and escapes" {
    $requests = $config.RequestsDirectory
    if (-not (Test-Path -LiteralPath $requests -PathType Container)) { [void](New-Item -ItemType Directory -Path $requests -Force) }
    $validPath = Join-Path $requests ("test-valid-" + $PID + ".json")
    $duplicatePath = Join-Path $requests ("test-duplicate-" + $PID + ".json")
    $cPath = Join-Path $requests ("test-c-" + $PID + ".json")
    $unknownPath = Join-Path $requests ("test-unknown-" + $PID + ".json")
    try {
        [System.IO.File]::WriteAllText($validPath, '{"schemaVersion":1,"operations":[{"action":"Status"},{"action":"Report"}]}')
        $actions = @(Read-DevRunnerManifest -ManifestFile $validPath -Config $config -Registry $registry)
        Assert-Equal 2 $actions.Count
        Assert-Equal "Status" $actions[0]
        [System.IO.File]::WriteAllText($duplicatePath, '{"schemaVersion":1,"operations":[{"action":"Status"},{"action":"Status"}]}')
        Assert-Throws { Read-DevRunnerManifest -ManifestFile $duplicatePath -Config $config -Registry $registry } "duplicate"
        [System.IO.File]::WriteAllText($cPath, '{"schemaVersion":1,"operations":[{"action":"DockerPrivileged"}]}')
        Assert-Throws { Read-DevRunnerManifest -ManifestFile $cPath -Config $config -Registry $registry } "manual-only"
        [System.IO.File]::WriteAllText($unknownPath, '{"schemaVersion":1,"operations":[{"action":"Status","approve":true}]}')
        Assert-Throws { Read-DevRunnerManifest -ManifestFile $unknownPath -Config $config -Registry $registry } "exactly one"
        Assert-Throws { Read-DevRunnerManifest -ManifestFile "C:\Windows\win.ini" -Config $config -Registry $registry } "outside"
    } finally {
        foreach ($path in @($validPath, $duplicatePath, $cPath, $unknownPath)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
    }
}

Invoke-Test "Source allowlist contains no arbitrary or destructive Docker primitives" {
    $source = [System.IO.File]::ReadAllText($modulePath)
    Assert-False ($source -match "(?i)--privileged") "privileged flag found"
    Assert-False ($source -match "(?i)docker\.sock|docker_engine") "Docker socket reference found"
    Assert-False ($source -match "(?i)--network\s+host") "host networking flag found"
    Assert-False ($source -match "(?i)docker\s+(stop|rm|kill)\b") "destructive Docker command found"
    $opsText = [System.IO.File]::ReadAllText((Join-Path $moduleRoot "operations.json"))
    Assert-False ($opsText -match '(?i)"command"\s*:') "operations file contains a command field"
}

Write-Host ""
Write-Host ("Tests: " + $script:Total + "  Passed: " + $script:Passed + "  Failed: " + $script:Failures.Count)
if ($script:Failures.Count -gt 0) {
    foreach ($failure in $script:Failures) { Write-Host ("  " + $failure) }
    exit 1
}
Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
exit 0