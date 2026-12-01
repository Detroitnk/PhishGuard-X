Set-StrictMode -Version 2.0

$script:DevRunnerRoot = Split-Path -Parent $PSScriptRoot

$script:Policy = [ordered]@{
    Status = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Show project, tool, and virtual-environment status." }
    Diagnostics = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Inspect Windows, identity, integrity, Python, Git, Docker, disk, directories, and ports." }
    Test = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Run the project unittest suite with the project virtual environment." }
    ValidateDataset = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Run only the dataset validation tests." }
    PipCheck = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Check Python dependency consistency without installing anything." }
    DockerCheck = @{ Category = "A"; Implemented = $true; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Check Docker client, server, context, containers, and images (read-only)." }
    DockerLogs = @{ Category = "A"; Implemented = $true; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $true; Description = "Read tail logs from a runner-owned container only." }
    ObscuraInspect = @{ Category = "A"; Implemented = $true; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Inspect the local Obscura image and verify its digest, OS, and architecture." }
    Report = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Summarize recent runner reports." }
    GitStatus = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Show git status for the project root." }
    GitDiff = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Show the unstaged diff for the project root." }
    GitLog = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Show the last 20 commits." }
    GitBranch = @{ Category = "A"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Show the current branch." }
    Train = @{ Category = "B"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Retrain the models with the project dataset and overwrite artifacts." }
    Streamlit = @{ Category = "B"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Start the local Streamlit app on 127.0.0.1:8501." }
    InstallRequirements = @{ Category = "B"; Implemented = $true; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Install Python requirements into the project virtual environment." }
    ObscuraPull = @{ Category = "B"; Implemented = $true; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Pull the pinned Obscura image, verify it, and tag it locally." }
    BrowserSmoke = @{ Category = "B"; Implemented = $true; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Run the seven-case controlled Obscura browser smoke test." }
    GitFetch = @{ Category = "B"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Fetch remote Git refs without changing the working tree." }
    GitPull = @{ Category = "B"; Implemented = $true; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Fast-forward pull only, and only from a clean working tree." }
    DockerPrivileged = @{ Category = "C"; Implemented = $false; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: privileged containers." }
    DockerHostNetwork = @{ Category = "C"; Implemented = $false; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: Docker host networking." }
    DockerSocketMount = @{ Category = "C"; Implemented = $false; RequiresDocker = $true; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: Docker socket mounts." }
    DeleteProject = @{ Category = "C"; Implemented = $false; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: deleting project directories." }
    GitResetHard = @{ Category = "C"; Implemented = $false; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Prohibited: destructive Git reset." }
    GitPushForce = @{ Category = "C"; Implemented = $false; RequiresDocker = $false; RequiresGit = $true; SupportsContainer = $false; Description = "Prohibited: force-pushing Git history." }
    SecurityModify = @{ Category = "C"; Implemented = $false; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: Windows security or firewall changes." }
    AdminShell = @{ Category = "C"; Implemented = $false; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "Prohibited: arbitrary administrator command execution." }
}

function Resolve-DevRunnerFullPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { throw "Path is required." }
    $full = [System.IO.Path]::GetFullPath($Path)
    while ($full.Length -gt 3) {
        $last = $full.Substring($full.Length - 1, 1)
        if ($last -ne "\" -and $last -ne "/") { break }
        $full = $full.Substring(0, $full.Length - 1)
    }
    return $full
}

function Test-DevRunnerPathInside {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Root)
    $fullPath = Resolve-DevRunnerFullPath $Path
    $fullRoot = Resolve-DevRunnerFullPath $Root
    if ([string]::Equals($fullPath, $fullRoot, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = $fullRoot + [System.IO.Path]::DirectorySeparatorChar
    return $fullPath.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Assert-DevRunnerPathInside {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Root, [string]$Label = "path")
    if (-not (Test-DevRunnerPathInside -Path $Path -Root $Root)) {
        throw "$Label is outside the allowed project directory: $Path"
    }
}

function Ensure-DevRunnerDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $Path -Force)
    }
}

function Write-DevRunnerUtf8 {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text)
    $parent = Split-Path -Parent $Path
    if ($parent) { Ensure-DevRunnerDirectory $parent }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-DevRunnerUtf8Line {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text)
    $parent = Split-Path -Parent $Path
    if ($parent) { Ensure-DevRunnerDirectory $parent }
    [System.IO.File]::AppendAllText($Path, $Text + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-DevRunnerConfig {
    param([string]$ConfigPath)
    if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = Join-Path $script:DevRunnerRoot "config.json" }
    $ConfigPath = Resolve-DevRunnerFullPath $ConfigPath
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) { throw "Runner config not found: $ConfigPath" }
    $raw = [System.IO.File]::ReadAllText($ConfigPath)
    $config = $raw | ConvertFrom-Json
    if ([int]$config.schemaVersion -ne 1) { throw "Unsupported config schema version." }

    $projectRoot = Resolve-DevRunnerFullPath (Join-Path $script:DevRunnerRoot ([string]$config.projectRootRelative))
    if (-not (Test-Path -LiteralPath $projectRoot -PathType Container)) { throw "Project root does not exist: $projectRoot" }
    $appRoot = Resolve-DevRunnerFullPath (Join-Path $projectRoot ([string]$config.appDirectoryRelative))
    Assert-DevRunnerPathInside -Path $appRoot -Root $projectRoot -Label "App directory"
    if (-not (Test-Path -LiteralPath $appRoot -PathType Container)) { throw "App directory does not exist: $appRoot" }

    $pythonPath = Resolve-DevRunnerFullPath (Join-Path $projectRoot ([string]$config.pythonRelative))
    Assert-DevRunnerPathInside -Path $pythonPath -Root $appRoot -Label "Python path"
    if ([System.IO.Path]::GetFileName($pythonPath) -ne "python.exe") { throw "The configured Python must be the venv python.exe." }

    $timeouts = @{}
    foreach ($property in $config.timeouts.PSObject.Properties) {
        $value = [int]$property.Value
        if ($value -lt 1 -or $value -gt 86400) { throw "Invalid timeout for $($property.Name)." }
        $timeouts[$property.Name] = $value
    }

    $limits = @{}
    foreach ($property in $config.limits.PSObject.Properties) {
        $limits[$property.Name] = [int]$property.Value
    }
    if ($limits.maxOutputBytes -lt 1024) { throw "maxOutputBytes is too small." }
    if ($limits.maxReportBytes -lt 1024) { throw "maxReportBytes is too small." }
    if ($limits.maxManifestOperations -lt 1 -or $limits.maxManifestOperations -gt 100) { throw "maxManifestOperations is out of range." }

    $ports = @()
    foreach ($port in @($config.ports)) {
        $number = [int]$port
        if ($number -lt 1 -or $number -gt 65535) { throw "Invalid port in config." }
        $ports += $number
    }

    $docker = [pscustomobject]@{
        Image = [string]$config.docker.image
        Tag = [string]$config.docker.tag
        IndexDigest = [string]$config.docker.indexDigest
        Amd64Digest = [string]$config.docker.amd64Digest
        Architecture = [string]$config.docker.architecture
        Os = [string]$config.docker.os
        RunnerContainerPrefixes = @($config.docker.runnerContainerPrefixes)
        AllowedImages = @($config.docker.allowedImages)
    }
    if ($docker.Image -ne "h4ckf0r0day/obscura") { throw "Unexpected Obscura image in config." }
    if ($docker.IndexDigest -notmatch "^sha256:[0-9a-f]{64}$") { throw "Invalid Obscura index digest." }
    if ($docker.Amd64Digest -notmatch "^sha256:[0-9a-f]{64}$") { throw "Invalid Obscura amd64 digest." }
    if ($docker.AllowedImages -notcontains $docker.Image) { throw "Obscura image is not in the image allowlist." }

    return [pscustomobject]@{
        ConfigPath = $ConfigPath
        DevRunnerRoot = $script:DevRunnerRoot
        ProjectRoot = $projectRoot
        AppRoot = $appRoot
        PythonPath = $pythonPath
        GitPath = Resolve-DevRunnerFullPath ([string]$config.gitExecutable)
        DockerPath = Resolve-DevRunnerFullPath ([string]$config.dockerExecutable)
        Timeouts = $timeouts
        Limits = $limits
        Ports = $ports
        ProtectedContainers = @($config.protectedContainers)
        Docker = $docker
        RequestsDirectory = Join-Path $script:DevRunnerRoot "requests"
        ReportsDirectory = Join-Path $script:DevRunnerRoot "reports"
        LogsDirectory = Join-Path $script:DevRunnerRoot "logs"
    }
}

function Get-DevRunnerUserIdentity {
    return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

function Test-DevRunnerIsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Parse-DevRunnerIntegrityLevel {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return "Unknown" }
    $match = [regex]::Match($Text, "S-1-16-(4096|8192|12288|16384|16385)")
    if ($match.Success) {
        switch ($match.Groups[1].Value) {
            "4096" { return "Low" }
            "8192" { return "Medium" }
            "12288" { return "High" }
            "16384" { return "System" }
            "16385" { return "Protected" }
        }
    }
    if ($Text -match "(?i)Low Mandatory Level") { return "Low" }
    if ($Text -match "(?i)Medium Mandatory Level") { return "Medium" }
    if ($Text -match "(?i)High Mandatory Level") { return "High" }
    if ($Text -match "(?i)System Mandatory Level") { return "System" }
    return "Unknown"
}

function Get-DevRunnerIntegrityLevel {
    $whoami = Join-Path $env:SystemRoot "System32\whoami.exe"
    if (-not (Test-Path -LiteralPath $whoami -PathType Leaf)) { return "Unknown" }
    try {
        $raw = & $whoami /groups 2>&1 | Out-String
        return Parse-DevRunnerIntegrityLevel -Text $raw
    } catch {
        return "Unknown"
    }
}

function Test-DevRunnerDockerEligible {
    param([string]$IntegrityLevel)
    return @("Medium", "High", "System") -contains $IntegrityLevel
}

function Assert-DevRunnerDockerEligible {
    param([string]$IntegrityLevel)
    if (-not (Test-DevRunnerDockerEligible $IntegrityLevel)) {
        throw "Docker actions require ordinary Windows PowerShell at Medium integrity or higher. Current level: $IntegrityLevel. Run the runner from an independent PowerShell window; do not change named-pipe permissions."
    }
}

function ConvertTo-DevRunnerArgumentString {
    param([string[]]$ArgumentList)
    if ($null -eq $ArgumentList) { return "" }
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($argument in @($ArgumentList)) {
        $value = ""
        if ($null -ne $argument) { $value = [string]$argument }
        if ($value.Length -eq 0) { $parts.Add('""'); continue }
        if ($value -notmatch '[\s"]') { $parts.Add($value); continue }
        $builder = New-Object System.Text.StringBuilder
        [void]$builder.Append('"')
        $backslashes = 0
        foreach ($character in $value.ToCharArray()) {
            if ($character -eq [char]92) { $backslashes++; continue }
            if ($character -eq [char]34) {
                if ($backslashes -gt 0) { [void]$builder.Append(('\' * (($backslashes * 2) + 1))) }
                else { [void]$builder.Append('\') }
                [void]$builder.Append('"')
                $backslashes = 0
                continue
            }
            if ($backslashes -gt 0) { [void]$builder.Append(('\' * $backslashes)); $backslashes = 0 }
            [void]$builder.Append($character)
        }
        if ($backslashes -gt 0) { [void]$builder.Append(('\' * ($backslashes * 2))) }
        [void]$builder.Append('"')
        $parts.Add($builder.ToString())
    }
    return ($parts -join " ")
}

function Limit-DevRunnerText {
    param([string]$Text, [int]$MaxBytes)
    if ($null -eq $Text) { $Text = "" }
    if ($MaxBytes -lt 64) { $MaxBytes = 64 }
    if ([System.Text.Encoding]::UTF8.GetByteCount($Text) -le $MaxBytes) { return $Text }
    $marker = [Environment]::NewLine + "[TRUNCATED: output exceeded $MaxBytes UTF-8 bytes]"
    $low = 0
    $high = $Text.Length
    while ($low -lt $high) {
        $mid = [int][Math]::Ceiling(($low + $high) / 2)
        $bytes = [System.Text.Encoding]::UTF8.GetByteCount($Text.Substring(0, $mid))
        if ($bytes -le $MaxBytes) { $low = $mid } else { $high = $mid - 1 }
    }
    return $Text.Substring(0, $low) + $marker
}

function Protect-DevRunnerText {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    $result = [string]$Text
    $patterns = @(
        @{ Pattern = '(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s]+'; Replacement = '$1[REDACTED]' },
        @{ Pattern = '(?i)((?:--password|--token|--secret)[= ])\S+'; Replacement = '$1[REDACTED]' },
        @{ Pattern = '(?i)((?:password|passwd|token|secret|api[_-]?key|access[_-]?key)\s*[=:]\s*)("[^"]*"|[^\s,;]+)'; Replacement = '$1[REDACTED]' },
        @{ Pattern = '(?i)(https?://[^/\s:@]+:)[^@\s]+@'; Replacement = '$1[REDACTED]@' },
        @{ Pattern = '(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+'; Replacement = '$1[REDACTED]' }
    )
    foreach ($pattern in $patterns) {
        $result = [regex]::Replace($result, $pattern.Pattern, $pattern.Replacement)
    }
    return $result
}

function Invoke-DevRunnerProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [int]$TimeoutSeconds = 60,
        [hashtable]$Environment = @{},
        [int]$MaxOutputBytes = 200000
    )
    $started = Get-Date
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return [pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); WorkingDirectory = $WorkingDirectory; ExitCode = 127; TimedOut = $false; StdOut = ""; StdErr = "Executable not found: $FilePath"; Truncated = $false; DurationMs = 0; Started = $true }
    }
    if (-not (Test-Path -LiteralPath $WorkingDirectory -PathType Container)) {
        return [pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); WorkingDirectory = $WorkingDirectory; ExitCode = 126; TimedOut = $false; StdOut = ""; StdErr = "Working directory not found: $WorkingDirectory"; Truncated = $false; DurationMs = 0; Started = $true }
    }
    if ($TimeoutSeconds -lt 1) { $TimeoutSeconds = 1 }
    $process = $null
    $timedOut = $false
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = ConvertTo-DevRunnerArgumentString -ArgumentList $ArgumentList
        $psi.WorkingDirectory = $WorkingDirectory
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
        foreach ($key in $Environment.Keys) { $psi.EnvironmentVariables[[string]$key] = [string]$Environment[$key] }
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $psi
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $exited = $process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $exited) {
            $timedOut = $true
            try { $process.Kill() } catch { }
            [void]$process.WaitForExit(5000)
        }
        $stdout = ""
        $stderr = ""
        $streamErrors = New-Object System.Collections.Generic.List[string]
        try {
            if ($stdoutTask.Wait(5000)) { $stdout = $stdoutTask.GetAwaiter().GetResult() }
            else { $streamErrors.Add("stdout stream did not close within 5 seconds") }
        } catch { $streamErrors.Add("stdout read failed: $($_.Exception.Message)") }
        try {
            if ($stderrTask.Wait(5000)) { $stderr = $stderrTask.GetAwaiter().GetResult() }
            else { $streamErrors.Add("stderr stream did not close within 5 seconds") }
        } catch { $streamErrors.Add("stderr read failed: $($_.Exception.Message)") }
        if ($streamErrors.Count -gt 0) {
            if ($stderr.Length -gt 0) { $stderr += [Environment]::NewLine }
            $stderr += "[runner] " + ($streamErrors -join "; ")
        }
        $exitCode = 0
        if ($timedOut) { $exitCode = 124 } else { $exitCode = $process.ExitCode }
        $maxBytes = $MaxOutputBytes
        if ($maxBytes -lt 1024) { $maxBytes = 1024 }
        $stdout = Protect-DevRunnerText (Limit-DevRunnerText -Text $stdout -MaxBytes $maxBytes)
        $stderr = Protect-DevRunnerText (Limit-DevRunnerText -Text $stderr -MaxBytes $maxBytes)
        $watch.Stop()
        return [pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); WorkingDirectory = $WorkingDirectory; ExitCode = $exitCode; TimedOut = $timedOut; StdOut = $stdout; StdErr = $stderr; Truncated = ($stdout.Length -ge $maxBytes -or $stderr.Length -ge $maxBytes); DurationMs = [int]$watch.ElapsedMilliseconds; Started = $true }
    } catch {
        $watch.Stop()
        return [pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); WorkingDirectory = $WorkingDirectory; ExitCode = 127; TimedOut = $false; StdOut = ""; StdErr = "Process start failed: $($_.Exception.Message)"; Truncated = $false; DurationMs = [int]$watch.ElapsedMilliseconds; Started = $false }
    } finally {
        if ($null -ne $process) { $process.Dispose() }
    }
}

function New-DevRunnerResult {
    param([int]$ExitCode = 0, [string]$ResultStatus = "Success", [string]$StdOut = "", [string]$StdErr = "", [string]$Summary = "", [object[]]$Commands = @(), [int]$Warnings = 0)
    return [pscustomobject]@{ ExitCode = $ExitCode; ResultStatus = $ResultStatus; StdOut = $StdOut; StdErr = $StdErr; Summary = $Summary; Commands = @($Commands); Warnings = $Warnings }
}

function Get-DevRunnerTimestamp { return (Get-Date).ToUniversalTime().ToString("o") }
function Get-DevRunnerFileStamp { return (Get-Date).ToString("yyyyMMdd-HHmmss-fff") }

function Write-DevRunnerArtifacts {
    param(
        [Parameter(Mandatory = $true)]$Operation,
        [Parameter(Mandatory = $true)][int]$ExitCode,
        [Parameter(Mandatory = $true)][string]$ResultStatus,
        [Parameter(Mandatory = $true)][string]$ApprovalStatus,
        [Parameter(Mandatory = $true)][datetime]$Started,
        [Parameter(Mandatory = $true)][int]$DurationMs,
        [string]$StdOut = "",
        [string]$StdErr = "",
        [object[]]$Commands = @(),
        [string]$Summary = "",
        [string]$IntegrityLevel = "Unknown",
        [string]$RequestSource = "CLI",
        [string]$ReportDirectory,
        [string]$LogDirectory,
        [int]$MaxReportBytes = 500000
    )
    if ([string]::IsNullOrWhiteSpace($ReportDirectory)) { $ReportDirectory = Join-Path $script:DevRunnerRoot "reports" }
    if ([string]::IsNullOrWhiteSpace($LogDirectory)) { $LogDirectory = Join-Path $script:DevRunnerRoot "logs" }
    Ensure-DevRunnerDirectory $ReportDirectory
    Ensure-DevRunnerDirectory $LogDirectory
    $timestamp = Get-DevRunnerTimestamp
    $outputCap = [int](($MaxReportBytes - 16384) / 2)
    if ($outputCap -lt 1024) { $outputCap = 1024 }
    $safeName = ($Operation.Name -replace "[^A-Za-z0-9_.-]", "_")
    $baseName = (Get-DevRunnerFileStamp) + "-" + $safeName
    $reportPath = Join-Path $ReportDirectory ($baseName + ".json")
    $suffix = 1
    while (Test-Path -LiteralPath $reportPath) { $reportPath = Join-Path $ReportDirectory ($baseName + "-" + $suffix + ".json"); $suffix++ }
    $report = [ordered]@{
        schemaVersion = 1
        operation = $Operation.Name
        timestampUtc = $timestamp
        timestampLocal = (Get-Date).ToString("o")
        user = Get-DevRunnerUserIdentity
        integrityLevel = $IntegrityLevel
        workingDirectory = (Get-Location).Path
        commandCategory = $Operation.Category
        approvalStatus = $ApprovalStatus
        requestSource = $RequestSource
        exitCode = $ExitCode
        executionDurationMs = $DurationMs
        resultStatus = $ResultStatus
        summary = Protect-DevRunnerText $Summary
        stdout = Protect-DevRunnerText (Limit-DevRunnerText -Text $StdOut -MaxBytes $outputCap)
        stderr = Protect-DevRunnerText (Limit-DevRunnerText -Text $StdErr -MaxBytes $outputCap)
        commands = @($Commands)
    }
    $json = $report | ConvertTo-Json -Depth 8
    Write-DevRunnerUtf8 -Path $reportPath -Text $json
    $logEntry = [ordered]@{
        timestampUtc = $timestamp
        operation = $Operation.Name
        category = $Operation.Category
        approvalStatus = $ApprovalStatus
        exitCode = $ExitCode
        resultStatus = $ResultStatus
        durationMs = $DurationMs
        reportPath = $reportPath
        summary = Protect-DevRunnerText $Summary
    }
    $logPath = Join-Path $LogDirectory ("devrunner-" + (Get-Date).ToString("yyyyMMdd") + ".jsonl")
    Add-DevRunnerUtf8Line -Path $logPath -Text ($logEntry | ConvertTo-Json -Compress -Depth 6)
    return $reportPath
}

function Get-DevRunnerOperationRegistry {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { $Path = Join-Path $script:DevRunnerRoot "operations.json" }
    $Path = Resolve-DevRunnerFullPath $Path
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Operations allowlist not found: $Path" }
    $document = ([System.IO.File]::ReadAllText($Path)) | ConvertFrom-Json
    if ([int]$document.schemaVersion -ne 1) { throw "Unsupported operations schema." }
    $declared = @($document.operations.PSObject.Properties)
    $knownNames = @($script:Policy.Keys)
    if ($declared.Count -ne $knownNames.Count) { throw "Operations allowlist and hardcoded policy count differ." }
    $registry = @{}
    foreach ($policyName in $knownNames) {
        $property = $document.operations.PSObject.Properties[$policyName]
        if ($null -eq $property) { throw "Missing operation in allowlist: $policyName" }
        $entry = $property.Value
        $policy = $script:Policy[$policyName]
        if ([string]$entry.category -ne [string]$policy.Category) { throw "Category mismatch for $policyName." }
        if ([bool]$entry.implemented -ne [bool]$policy.Implemented) { throw "Implementation mismatch for $policyName." }
        if ([bool]$entry.requiresDocker -ne [bool]$policy.RequiresDocker) { throw "Docker requirement mismatch for $policyName." }
        if ([bool]$entry.requiresGit -ne [bool]$policy.RequiresGit) { throw "Git requirement mismatch for $policyName." }
        if ([bool]$entry.supportsContainer -ne [bool]$policy.SupportsContainer) { throw "Container support mismatch for $policyName." }
        if ([string]::IsNullOrWhiteSpace([string]$entry.description)) { throw "Missing description for $policyName." }
        $registry[$policyName.ToLowerInvariant()] = [pscustomobject]@{
            Name = $policyName
            Category = [string]$policy.Category
            Implemented = [bool]$policy.Implemented
            RequiresDocker = [bool]$policy.RequiresDocker
            RequiresGit = [bool]$policy.RequiresGit
            SupportsContainer = [bool]$policy.SupportsContainer
            Description = [string]$entry.description
        }
    }
    foreach ($property in $declared) {
        if (-not $script:Policy.Contains($property.Name)) { throw "Unknown operation in allowlist: $($property.Name)" }
    }
    return $registry
}

function Resolve-DevRunnerOperation {
    param([string]$Action, [hashtable]$Registry)
    if ([string]::IsNullOrWhiteSpace($Action)) { throw "Action is required." }
    if ($null -eq $Registry) { $Registry = Get-DevRunnerOperationRegistry }
    $key = $Action.Trim().ToLowerInvariant()
    if (-not $Registry.ContainsKey($key)) { throw "Unknown or unsupported action: $Action" }
    return $Registry[$key]
}

function Get-DevRunnerApproval {
    param(
        [Parameter(Mandatory = $true)]$Operation,
        [bool]$Approved = $false,
        [switch]$NonInteractive,
        [scriptblock]$Prompt
    )
    if ($Operation.Category -eq "A") { return [pscustomobject]@{ Allowed = $true; Status = "NotRequired"; Reason = "Automatic category A." } }
    if ($Operation.Category -eq "C") { return [pscustomobject]@{ Allowed = $false; Status = "ManualOnly"; Reason = "Category C is manual-only and is never executed by this runner." } }
    if ($Approved) { return [pscustomobject]@{ Allowed = $true; Status = "ApprovedBySwitch"; Reason = "Approval was supplied with -Approve." } }
    if ($NonInteractive) { return [pscustomobject]@{ Allowed = $false; Status = "Denied"; Reason = "Category B requires interactively entered approval or -Approve; noninteractive run denied." } }
    $answer = ""
    if ($null -ne $Prompt) { $answer = [string](& $Prompt $Operation) }
    else { $answer = [string](Read-Host ("Type yes to approve {0} ({1})" -f $Operation.Name, $Operation.Category)) }
    if ($answer.Trim() -match "^(?i:y|yes)$") { return [pscustomobject]@{ Allowed = $true; Status = "ApprovedInteractively"; Reason = "Operator approved interactively." } }
    return [pscustomobject]@{ Allowed = $false; Status = "Denied"; Reason = "Operator did not approve." }
}

function Get-DevRunnerActionPreview {
    param([Parameter(Mandatory = $true)]$Operation, [Parameter(Mandatory = $true)]$Config, [string]$Container)
    $python = $Config.PythonPath
    $docker = $Config.DockerPath
    $displayContainer = $Container
    if ($null -ne $displayContainer) { $displayContainer = $displayContainer -replace "[^A-Za-z0-9_.-]", "?" }
    switch ($Operation.Name) {
        "Status" { return @("Collect local paths, tool presence, identity, and integrity; no changes.") }
        "Diagnostics" { return @("Read-only checks: Windows identity, integrity, Python venv, Git, Docker client/server, disk, directories, ports.") }
        "Test" { return @("$python -m unittest discover -s tests -v  (cwd: $($Config.AppRoot))") }
        "ValidateDataset" { return @("$python -m unittest discover -s tests -p test_dataset.py -v  (cwd: $($Config.AppRoot))") }
        "PipCheck" { return @("$python -m pip check  (cwd: $($Config.AppRoot))") }
        "DockerCheck" { return @("$docker version", "$docker info", "$docker context show", "$docker ps -a --format ...", "$docker image ls --format ...", "Read-only; no container is started, stopped, or removed.") }
        "DockerLogs" { return @("$docker logs --tail 200 --timestamps $displayContainer", "Only runner-owned container names are accepted.") }
        "ObscuraInspect" { return @("$docker image inspect $($Config.Docker.Image):latest --format {{json .}}", "Verify digest, OS, and architecture; no pull and no execution.") }
        "ObscuraPull" { return @("$docker pull $($Config.Docker.Image)@$($Config.Docker.IndexDigest)", "$docker tag <verified-digest> $($Config.Docker.Image):$($Config.Docker.Tag)", "$docker tag <verified-digest> $($Config.Docker.Image):latest", "Verify image metadata after tagging.") }
        "BrowserSmoke" { return @("Verify the pinned Obscura image first.", "Select base Python 3.12 from the venv pyvenv.cfg (outside the Low-labeled project).", "Run tests/manual_browser_smoke.py  (cwd: $($Config.AppRoot))", "Seven controlled local cases only; no public or malicious website is loaded.") }
        "Train" { return @("$python train.py  (cwd: $($Config.AppRoot))", "Overwrites model artifacts; approval required.") }
        "Streamlit" { return @("Select Medium-integrity Python (fallback to unlabeled pyvenv.cfg base Python if venv inherits Low label).", "Run -m streamlit run app.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false", "Local loopback only; stops when the runner process is stopped.") }
        "InstallRequirements" { return @("$python -m pip install -r requirements.txt  (cwd: $($Config.AppRoot))", "Changes the project virtual environment; approval required.") }
        "GitStatus" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) status --short --branch") }
        "GitDiff" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) diff --no-ext-diff --") }
        "GitLog" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) log --oneline -n 20") }
        "GitBranch" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) branch --show-current") }
        "GitFetch" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) fetch --prune", "Updates remote-tracking refs only; approval required.") }
        "GitPull" { return @("$($Config.GitPath) -C $($Config.ProjectRoot) status --porcelain", "$($Config.GitPath) -C $($Config.ProjectRoot) pull --ff-only", "Refuses a dirty working tree; approval required.") }
        "Report" { return @("Read recent JSON reports from tools/devrunner/reports; no commands executed.") }
        default { return @("No preview available.") }
    }
}

function Test-DevRunnerPort {
    param([Parameter(Mandatory = $true)][int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne(500)) { return $false }
        $client.EndConnect($async)
        return $true
    } catch { return $false } finally { $client.Close() }
}

function Get-DevRunnerDiskFreeGB {
    param([string]$Drive = "C")
    try {
        $item = Get-PSDrive -Name $Drive -ErrorAction Stop
        return [math]::Round(($item.Free / 1GB), 2)
    } catch { return $null }
}

function New-DevRunnerStep {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [int]$TimeoutSeconds = 60,
        [hashtable]$Environment = @{}
    )
    return [pscustomobject]@{ Label = $Label; FilePath = $FilePath; Arguments = @($Arguments); WorkingDirectory = $WorkingDirectory; TimeoutSeconds = $TimeoutSeconds; Environment = $Environment }
}

function Invoke-DevRunnerStep {
    param([Parameter(Mandatory = $true)]$Step, [Parameter(Mandatory = $true)][scriptblock]$Executor)
    $spec = @{ FilePath = $Step.FilePath; ArgumentList = @($Step.Arguments); WorkingDirectory = $Step.WorkingDirectory; TimeoutSeconds = [int]$Step.TimeoutSeconds; Environment = $Step.Environment }
    $result = & $Executor $spec
    if ($null -eq $result) { throw "Process executor returned no result for $($Step.Label)." }
    $exitCode = [int]$result.ExitCode
    $timedOut = [bool]$result.TimedOut
    $stdout = ""
    $stderr = ""
    if ($null -ne $result.StdOut) { $stdout = [string]$result.StdOut }
    if ($null -ne $result.StdErr) { $stderr = [string]$result.StdErr }
    $duration = 0
    if ($null -ne $result.DurationMs) { $duration = [int]$result.DurationMs }
    $command = [pscustomobject]@{ Label = $Step.Label; Executable = $Step.FilePath; Arguments = @($Step.Arguments); WorkingDirectory = $Step.WorkingDirectory; ExitCode = $exitCode; TimedOut = $timedOut; DurationMs = $duration }
    return [pscustomobject]@{ Step = $Step; Result = $result; Command = $command; StdOut = $stdout; StdErr = $stderr; ExitCode = $exitCode; TimedOut = $timedOut }
}

function Invoke-DevRunnerSteps {
    param(
        [object[]]$Steps = @(),
        [Parameter(Mandatory = $true)][scriptblock]$Executor,
        [bool]$StopOnError = $true,
        [int]$MaxOutputBytes = 400000
    )
    $executions = @()
    $commands = @()
    $stdoutParts = @()
    $stderrParts = @()
    $exitCode = 0
    $timedOut = $false
    $warnings = 0
    foreach ($step in @($Steps)) {
        $execution = Invoke-DevRunnerStep -Step $step -Executor $Executor
        $executions += $execution
        $commands += $execution.Command
        $stdoutParts += ("===== " + $step.Label + " =====" + [Environment]::NewLine + $execution.StdOut)
        if (-not [string]::IsNullOrWhiteSpace($execution.StdErr)) { $stderrParts += ("===== " + $step.Label + " =====" + [Environment]::NewLine + $execution.StdErr) }
        $exitCode = $execution.ExitCode
        if ($execution.TimedOut) { $timedOut = $true; $exitCode = 124 }
        if ($execution.ExitCode -ne 0) {
            if ($StopOnError) { break }
            $warnings++
        }
    }
    $status = "Success"
    if ($timedOut) { $status = "TimedOut" } elseif ($exitCode -ne 0) { $status = "Failed" }
    $result = New-DevRunnerResult -ExitCode $exitCode -ResultStatus $status -StdOut (Limit-DevRunnerText -Text ($stdoutParts -join [Environment]::NewLine) -MaxBytes $MaxOutputBytes) -StdErr (Limit-DevRunnerText -Text ($stderrParts -join [Environment]::NewLine) -MaxBytes $MaxOutputBytes) -Commands $commands -Warnings $warnings
    $result | Add-Member -NotePropertyName Executions -NotePropertyValue @($executions)
    return $result
}

function Get-DevRunnerTimeout {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][string]$OperationName, [int]$Override = 0)
    if ($Override -gt 0) { return $Override }
    if ($Config.Timeouts.ContainsKey($OperationName)) { return [int]$Config.Timeouts[$OperationName] }
    return 60
}

function Invoke-DevRunnerStatusAction {
    param([Parameter(Mandatory = $true)]$Config, [string]$IntegrityLevel)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Project root: " + $Config.ProjectRoot)
    $lines.Add("App directory: " + $Config.AppRoot)
    $lines.Add("Virtual-environment Python: " + $Config.PythonPath + " [" + (Test-Path -LiteralPath $Config.PythonPath -PathType Leaf) + "]")
    $lines.Add("Git executable: " + $Config.GitPath + " [" + (Test-Path -LiteralPath $Config.GitPath -PathType Leaf) + "]")
    $lines.Add("Docker executable: " + $Config.DockerPath + " [" + (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf) + "]")
    $lines.Add("User: " + (Get-DevRunnerUserIdentity))
    $lines.Add("Administrator group token: " + (Test-DevRunnerIsAdministrator) + " (no elevation performed)")
    $lines.Add("Integrity level: " + $IntegrityLevel)
    $lines.Add("Docker actions allowed at this level: " + (Test-DevRunnerDockerEligible $IntegrityLevel))
    $lines.Add("Reports directory: " + $Config.ReportsDirectory)
    $lines.Add("Logs directory: " + $Config.LogsDirectory)
    return New-DevRunnerResult -ExitCode 0 -ResultStatus "Success" -StdOut ($lines -join [Environment]::NewLine) -Summary "Local status collected; no commands executed."
}

function Invoke-DevRunnerDiagnosticsAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [string]$IntegrityLevel)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Windows: " + [Environment]::OSVersion.VersionString)
    $lines.Add("PowerShell: " + $PSVersionTable.PSVersion.ToString() + " (" + $PSVersionTable.PSEdition + ")")
    $lines.Add("User: " + (Get-DevRunnerUserIdentity))
    $lines.Add("Administrator group token: " + (Test-DevRunnerIsAdministrator) + " (no elevation performed)")
    $lines.Add("Integrity level: " + $IntegrityLevel)
    $lines.Add("Docker actions eligible: " + (Test-DevRunnerDockerEligible $IntegrityLevel))
    $disk = Get-DevRunnerDiskFreeGB
    if ($null -eq $disk) { $lines.Add("Disk free: unavailable") } else { $lines.Add("Disk free (C:): $disk GB") }
    foreach ($folder in @($Config.ProjectRoot, $Config.AppRoot, (Join-Path $Config.AppRoot "tests"), (Join-Path $Config.AppRoot "data"), (Join-Path $Config.AppRoot "artifacts"))) {
        $lines.Add("Directory: $folder [" + (Test-Path -LiteralPath $folder -PathType Container) + "]")
    }
    foreach ($port in @($Config.Ports)) { $lines.Add("Port ${port} in use: " + (Test-DevRunnerPort -Port $port)) }

    $steps = @()
    if (Test-Path -LiteralPath $Config.PythonPath -PathType Leaf) {
        $steps += New-DevRunnerStep -Label "python-version" -FilePath $Config.PythonPath -Arguments @("--version") -WorkingDirectory $Config.AppRoot -TimeoutSeconds 30
        $steps += New-DevRunnerStep -Label "python-runtime" -FilePath $Config.PythonPath -Arguments @("-c", "import sys; print(sys.executable); print(sys.version)") -WorkingDirectory $Config.AppRoot -TimeoutSeconds 30
    } else {
        $lines.Add("ERROR: configured venv Python is missing; system Python fallback is prohibited.")
    }
    if (Test-Path -LiteralPath $Config.GitPath -PathType Leaf) {
        $steps += New-DevRunnerStep -Label "git-version" -FilePath $Config.GitPath -Arguments @("--version") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30
    } else {
        $lines.Add("WARNING: configured Git executable is missing.")
    }
    if (Test-DevRunnerDockerEligible $IntegrityLevel) {
        if (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf) {
            $steps += New-DevRunnerStep -Label "docker-version" -FilePath $Config.DockerPath -Arguments @("version") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 60
            $steps += New-DevRunnerStep -Label "docker-context" -FilePath $Config.DockerPath -Arguments @("context", "show") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30
        } else {
            $lines.Add("WARNING: configured Docker executable is missing.")
        }
    } else {
        $lines.Add("Docker checks skipped: current process is not Medium integrity or higher. Run the runner from an independent PowerShell window.")
    }

    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $false -MaxOutputBytes 300000
    $lines.Add("")
    $lines.Add($run.StdOut)
    if (-not [string]::IsNullOrWhiteSpace($run.StdErr)) { $lines.Add("STDERR:"); $lines.Add($run.StdErr) }
    $exit = 0
    if (-not (Test-Path -LiteralPath $Config.PythonPath -PathType Leaf)) { $exit = 1 }
    if (-not (Test-Path -LiteralPath (Join-Path $Config.AppRoot "tests") -PathType Container)) { $exit = 1 }
    return New-DevRunnerResult -ExitCode $exit -ResultStatus ($(if ($exit -eq 0) { "Success" } else { "Failed" })) -StdOut ($lines -join [Environment]::NewLine) -StdErr $run.StdErr -Summary "Diagnostics completed; Docker access is reported separately from basic project health." -Commands $run.Commands -Warnings $run.Warnings
}

function Test-DevRunnerFileHasLowIntegrity {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return $false }
    $icacls = Join-Path $env:SystemRoot "System32\icacls.exe"
    if (-not (Test-Path -LiteralPath $icacls -PathType Leaf)) { return $false }
    try {
        $output = & $icacls $FilePath 2>&1 | Out-String
        return ($output -match "Low Mandatory Level|S-1-16-4096")
    } catch {
        return $false
    }
}

function Get-DevRunnerMediumPython {
    param([Parameter(Mandatory = $true)]$Config, [switch]$RequireExternalIfLow)
    $venvPython = $Config.PythonPath
    $envMap = @{}
    $selected = $venvPython
    if ($RequireExternalIfLow -and (Test-DevRunnerFileHasLowIntegrity -FilePath $venvPython)) {
        $candidate = Get-DevRunnerSmokePython -VenvPython $venvPython
        if ($candidate -and ($candidate -ne $venvPython)) {
            $selected = $candidate
            $venvSite = Join-Path (Split-Path -Parent (Split-Path -Parent $venvPython)) "Lib\site-packages"
            $envMap["PYTHONNOUSERSITE"] = "1"
            $envMap["PYTHONPATH"] = ($Config.AppRoot + [System.IO.Path]::PathSeparator + $venvSite)
        }
    }
    return [pscustomobject]@{
        FilePath = $selected
        Environment = $envMap
    }
}

function Invoke-DevRunnerPythonAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)]$Operation, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutOverride = 0)
    if (-not (Test-Path -LiteralPath $Config.PythonPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Configured venv Python is missing: $($Config.PythonPath). System Python fallback is prohibited." -Summary "Python action blocked." }
    $arguments = @()
    $useMediumFallback = $false
    $extraEnv = @{}
    switch ($Operation.Name) {
        "Test" { $arguments = @("-m", "unittest", "discover", "-s", "tests", "-v"); $useMediumFallback = $true }
        "ValidateDataset" { $arguments = @("-m", "unittest", "discover", "-s", "tests", "-p", "test_dataset.py", "-v"); $useMediumFallback = $true }
        "PipCheck" { $arguments = @("-m", "pip", "check") }
        "InstallRequirements" { $arguments = @("-m", "pip", "install", "-r", "requirements.txt") }
        "Train" { $arguments = @("train.py"); $useMediumFallback = $true }
        "Streamlit" {
            if (Test-DevRunnerPort -Port 8501) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdErr "Port 8501 is already in use; refusing to start a second Streamlit server." -Summary "Streamlit not started." }
            $arguments = @("-m", "streamlit", "run", "app.py", "--server.headless", "true", "--server.address", "127.0.0.1", "--server.port", "8501", "--browser.gatherUsageStats", "false")
            $useMediumFallback = $true
            if (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf) {
                $extraEnv["PHISHGUARD_OBSCURA_DOCKER"] = $Config.DockerPath
            }
        }
        default { return New-DevRunnerResult -ExitCode 4 -ResultStatus "Rejected" -StdErr "Unsupported Python action: $($Operation.Name)" }
    }
    $runtime = Get-DevRunnerMediumPython -Config $Config -RequireExternalIfLow:$useMediumFallback
    foreach ($key in $extraEnv.Keys) { $runtime.Environment[$key] = $extraEnv[$key] }
    $timeout = Get-DevRunnerTimeout -Config $Config -OperationName $Operation.Name -Override $TimeoutOverride
    $steps = @(New-DevRunnerStep -Label $Operation.Name -FilePath $runtime.FilePath -Arguments $arguments -WorkingDirectory $Config.AppRoot -TimeoutSeconds $timeout -Environment $runtime.Environment)
    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $true -MaxOutputBytes 400000
    $run.Summary = "$($Operation.Name) completed with exit code $($run.ExitCode)."
    return $run
}

function Assert-DevRunnerContainerName {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)]$Config)
    if ([string]::IsNullOrWhiteSpace($Name)) { throw "A runner-owned container name is required." }
    foreach ($protected in @($Config.ProtectedContainers)) {
        if ([string]::Equals($Name, [string]$protected, [System.StringComparison]::OrdinalIgnoreCase)) { throw "Refusing to access protected existing container: $Name" }
    }
    $allowed = $false
    foreach ($prefix in @($Config.Docker.RunnerContainerPrefixes)) {
        if ($Name.StartsWith([string]$prefix, [System.StringComparison]::OrdinalIgnoreCase)) { $allowed = $true; break }
    }
    if (-not $allowed) { throw "Only runner-owned container names are allowed: $Name" }
    if ($Name -notmatch "^phishguard-(obscura|devrunner)-[a-z0-9][a-z0-9_.-]{0,62}$") { throw "Container name is not in the runner-owned format: $Name" }
    return $Name
}

function Invoke-DevRunnerDockerCheckAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [string]$IntegrityLevel)
    if (-not (Test-DevRunnerDockerEligible $IntegrityLevel)) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdErr "Docker actions require Medium integrity or higher. Current level: $IntegrityLevel. The runner must be started from an independent ordinary PowerShell window." -Summary "Docker not contacted." }
    if (-not (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Docker executable not found: $($Config.DockerPath)" -Summary "Docker client missing." }
    $steps = @(
        (New-DevRunnerStep -Label "docker-version" -FilePath $Config.DockerPath -Arguments @("version") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 60),
        (New-DevRunnerStep -Label "docker-info" -FilePath $Config.DockerPath -Arguments @("info") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 60),
        (New-DevRunnerStep -Label "docker-context" -FilePath $Config.DockerPath -Arguments @("context", "show") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30),
        (New-DevRunnerStep -Label "docker-containers" -FilePath $Config.DockerPath -Arguments @("ps", "-a", "--format", "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30),
        (New-DevRunnerStep -Label "docker-images" -FilePath $Config.DockerPath -Arguments @("image", "ls", "--format", "table {{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30)
    )
    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $false -MaxOutputBytes 400000
    $executions = @($run.Executions)
    $versionExecution = $executions[0]
    $infoExecution = $executions[1]
    $serverReachable = $false
    if ($versionExecution.ExitCode -eq 0 -and $versionExecution.StdOut -match "(?m)^Server:") { $serverReachable = $true }
    if ($infoExecution.ExitCode -ne 0) { $serverReachable = $false }
    if (-not $serverReachable) {
        $run.ExitCode = 2
        $run.ResultStatus = "Blocked"
        $run.Summary = "Docker client is present, but the Docker server is not reachable from this process. Run the runner from ordinary Medium-integrity PowerShell; do not alter named-pipe permissions."
        return $run
    }
    $run.ExitCode = 0
    $run.ResultStatus = "Success"
    $run.Summary = "Docker server reachable; read-only context, container, and image information collected."
    return $run
}

function Invoke-DevRunnerDockerLogsAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [string]$Container, [int]$TimeoutOverride = 0)
    if ([string]::IsNullOrWhiteSpace($Container)) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdErr "DockerLogs requires -Container with a runner-owned container name." -Summary "No container specified." }
    try { [void](Assert-DevRunnerContainerName -Name $Container -Config $Config) } catch { return New-DevRunnerResult -ExitCode 4 -ResultStatus "Rejected" -StdErr $_.Exception.Message -Summary "Container rejected." }
    if (-not (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Docker executable not found: $($Config.DockerPath)" }
    $timeout = Get-DevRunnerTimeout -Config $Config -OperationName "DockerLogs" -Override $TimeoutOverride
    $steps = @(New-DevRunnerStep -Label "docker-logs" -FilePath $Config.DockerPath -Arguments @("logs", "--tail", "200", "--timestamps", $Container) -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds $timeout)
    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $true -MaxOutputBytes 400000
    $run.Summary = "Tail logs read for runner-owned container $Container."
    return $run
}

function Test-DevRunnerObscuraImage {
    param([Parameter(Mandatory = $true)]$Image, [Parameter(Mandatory = $true)]$Docker)
    $architecture = [string]$Image.Architecture
    $os = [string]$Image.Os
    $digests = @()
    foreach ($digest in @($Image.RepoDigests)) { if ($null -ne $digest) { $digests += [string]$digest } }
    $expected = @(($Docker.Image + "@" + $Docker.IndexDigest), ($Docker.Image + "@" + $Docker.Amd64Digest))
    $matched = ""
    foreach ($candidate in $expected) { if ($digests -contains $candidate) { $matched = $candidate; break } }
    $verified = ($architecture -eq $Docker.Architecture) -and ($os -eq $Docker.Os) -and (-not [string]::IsNullOrWhiteSpace($matched))
    $reason = ""
    if (-not $verified) { $reason = "Image metadata did not match the pinned digest, OS, and architecture." }
    return [pscustomobject]@{ Verified = $verified; Reason = $reason; Architecture = $architecture; Os = $os; RepoDigests = @($digests); MatchedDigest = $matched }
}

function Get-DevRunnerObscuraInspection {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutSeconds = 60)
    $step = New-DevRunnerStep -Label "obscura-inspect" -FilePath $Config.DockerPath -Arguments @("image", "inspect", ($Config.Docker.Image + ":latest"), "--format", "{{json .}}") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds $TimeoutSeconds
    $execution = Invoke-DevRunnerStep -Step $step -Executor $Executor
    if ($execution.ExitCode -ne 0) { return [pscustomobject]@{ Execution = $execution; Image = $null; Check = $null; Error = "Image inspect failed." } }
    try {
        $parsed = @($execution.StdOut | ConvertFrom-Json)
        if ($parsed.Count -lt 1) { throw "No image object returned." }
        $check = Test-DevRunnerObscuraImage -Image $parsed[0] -Docker $Config.Docker
        return [pscustomobject]@{ Execution = $execution; Image = $parsed[0]; Check = $check; Error = "" }
    } catch {
        return [pscustomobject]@{ Execution = $execution; Image = $null; Check = $null; Error = "Image metadata could not be parsed: $($_.Exception.Message)" }
    }
}

function Invoke-DevRunnerObscuraInspectAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutOverride = 0)
    if (-not (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Docker executable not found: $($Config.DockerPath)" }
    $timeout = Get-DevRunnerTimeout -Config $Config -OperationName "ObscuraInspect" -Override $TimeoutOverride
    $inspection = Get-DevRunnerObscuraInspection -Config $Config -Executor $Executor -TimeoutSeconds $timeout
    $stdout = $inspection.Execution.StdOut
    $stderr = $inspection.Execution.StdErr
    if ($inspection.Check -and $inspection.Check.Verified) {
        $summary = "Obscura image verified: $($inspection.Check.Architecture) / $($inspection.Check.Os); digest $($inspection.Check.MatchedDigest)."
        $stdout = $stdout + [Environment]::NewLine + $summary
        return New-DevRunnerResult -ExitCode 0 -ResultStatus "Success" -StdOut $stdout -StdErr $stderr -Summary $summary -Commands @($inspection.Execution.Command)
    }
    if ($inspection.Check) { $stderr = $stderr + [Environment]::NewLine + $inspection.Check.Reason } else { $stderr = $stderr + [Environment]::NewLine + $inspection.Error }
    return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $stdout -StdErr $stderr -Summary "Obscura image is not present or not pinned to the verified digest. Use ObscuraPull with approval." -Commands @($inspection.Execution.Command)
}

function Invoke-DevRunnerObscuraPullAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutOverride = 0)
    if (-not (Test-Path -LiteralPath $Config.DockerPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Docker executable not found: $($Config.DockerPath)" }
    $timeout = Get-DevRunnerTimeout -Config $Config -OperationName "ObscuraPull" -Override $TimeoutOverride
    $reference = $Config.Docker.Image + "@" + $Config.Docker.IndexDigest
    $tagged = $Config.Docker.Image + ":" + $Config.Docker.Tag
    $latest = $Config.Docker.Image + ":latest"
    $steps = @(
        (New-DevRunnerStep -Label "obscura-pull" -FilePath $Config.DockerPath -Arguments @("pull", $reference) -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds $timeout),
        (New-DevRunnerStep -Label "obscura-tag-version" -FilePath $Config.DockerPath -Arguments @("tag", $reference, $tagged) -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30),
        (New-DevRunnerStep -Label "obscura-tag-latest" -FilePath $Config.DockerPath -Arguments @("tag", $reference, $latest) -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30),
        (New-DevRunnerStep -Label "obscura-inspect" -FilePath $Config.DockerPath -Arguments @("image", "inspect", $latest, "--format", "{{json .}}") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 60)
    )
    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $true -MaxOutputBytes 400000
    if ($run.ExitCode -ne 0) { $run.Summary = "Obscura pull/tag failed before verification."; return $run }
    $executions = @($run.Executions)
    $inspectExecution = $executions[$executions.Count - 1]
    try {
        $parsed = @($inspectExecution.StdOut | ConvertFrom-Json)
        if ($parsed.Count -lt 1) { throw "No image object returned." }
        $check = Test-DevRunnerObscuraImage -Image $parsed[0] -Docker $Config.Docker
    } catch { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $run.StdOut -StdErr ("Image metadata could not be parsed: " + $_.Exception.Message) -Summary "Obscura pull completed but verification failed." -Commands $run.Commands }
    if (-not $check.Verified) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $run.StdOut -StdErr $check.Reason -Summary "Obscura image verification failed." -Commands $run.Commands }
    $run.ExitCode = 0
    $run.ResultStatus = "Success"
    $run.Summary = "Obscura image pulled and verified: $($check.Architecture) / $($check.Os); digest $($check.MatchedDigest)."
    return $run
}

function Get-DevRunnerSmokePython {
    param([Parameter(Mandatory = $true)][string]$VenvPython)
    # The project tree can inherit a Low mandatory label from the workspace.
    # A normal user cannot raise that label without SeRelabelPrivilege. Use the
    # venv's base interpreter for the stdlib-only smoke harness instead.
    $venvRoot = Split-Path -Parent (Split-Path -Parent $VenvPython)
    $configPath = Join-Path $venvRoot "pyvenv.cfg"
    $candidate = $null
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        try {
            $lines = @(Get-Content -LiteralPath $configPath -ErrorAction Stop)
            $baseHome = $null
            $version = $null
            foreach ($line in $lines) {
                if (-not $candidate -and $line -match '^\s*executable\s*=\s*(.+?)\s*$') { $candidate = $Matches[1].Trim().Trim('"'); continue }
                if (-not $baseHome -and $line -match '^\s*home\s*=\s*(.+?)\s*$') { $baseHome = $Matches[1].Trim().Trim('"'); continue }
                if (-not $version -and $line -match '^\s*version\s*=\s*(.+?)\s*$') { $version = $Matches[1].Trim() }
            }
            if (-not $candidate -and $baseHome) { $candidate = Join-Path $baseHome "python.exe" }
        } catch {}
    }

    # If the pyvenv.cfg candidate does not exist on disk, look for a system Python outside the project tree
    if (-not $candidate -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        $fallbacks = @(
            "C:\Program Files\Python311\python.exe",
            "C:\Python314\python.exe",
            "C:\Program Files\Python312\python.exe",
            "C:\Python312\python.exe"
        )
        try {
            $whereList = @(where.exe python 2>$null)
            if ($whereList) { $fallbacks += $whereList }
        } catch {}
        $found = $null
        foreach ($fb in $fallbacks) {
            if (-not [string]::IsNullOrWhiteSpace($fb)) {
                $trimmed = $fb.Trim().Trim('"')
                if ((Test-Path -LiteralPath $trimmed -PathType Leaf) -and ([System.IO.Path]::GetFileName($trimmed).ToLower() -eq "python.exe")) {
                    $found = $trimmed
                    break
                }
            }
        }
        if ($found) {
            $candidate = $found
        } else {
            return $VenvPython
        }
    }

    if ([string]::IsNullOrWhiteSpace($candidate)) { return $VenvPython }
    if (-not [System.IO.Path]::IsPathRooted($candidate)) { return $VenvPython }
    if ([System.IO.Path]::GetFileName($candidate) -ne "python.exe") { return $VenvPython }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { return $VenvPython }
    # A base interpreter inside the Low-labeled project would defeat the fix.
    try {
        $fullCandidate = [System.IO.Path]::GetFullPath($candidate)
        $appRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $venvRoot))
        $projectRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $appRoot))
        foreach ($root in @($appRoot, $projectRoot)) {
            if ($fullCandidate.StartsWith($root + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) { return $VenvPython }
        }
    } catch { return $VenvPython }
    return $candidate
}

function Invoke-DevRunnerBrowserSmokeAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutOverride = 0)
    if (-not (Test-Path -LiteralPath $Config.PythonPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Configured venv Python is missing: $($Config.PythonPath)." }
    $inspection = Get-DevRunnerObscuraInspection -Config $Config -Executor $Executor -TimeoutSeconds 60
    if (-not $inspection.Check -or -not $inspection.Check.Verified) {
        $reason = "Obscura image is not verified; run ObscuraPull first. "
        if ($inspection.Check) { $reason += $inspection.Check.Reason } elseif ($inspection.Error) { $reason += $inspection.Error }
        return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $inspection.Execution.StdOut -StdErr ($inspection.Execution.StdErr + [Environment]::NewLine + $reason) -Summary "Browser smoke test not started." -Commands @($inspection.Execution.Command)
    }
    $timeout = Get-DevRunnerTimeout -Config $Config -OperationName "BrowserSmoke" -Override $TimeoutOverride
    $smokePython = Get-DevRunnerSmokePython -VenvPython $Config.PythonPath
    $environment = @{ PHISHGUARD_OBSCURA_DOCKER = $Config.DockerPath }
    $step = New-DevRunnerStep -Label "browser-smoke" -FilePath $smokePython -Arguments @("tests/manual_browser_smoke.py") -WorkingDirectory $Config.AppRoot -TimeoutSeconds $timeout -Environment $environment
    $run = Invoke-DevRunnerSteps -Steps @($step) -Executor $Executor -StopOnError $true -MaxOutputBytes 400000
    $run.Summary = "Controlled seven-case Obscura browser smoke test finished with exit code $($run.ExitCode)."
    return $run
}

function Invoke-DevRunnerGitAction {
    param([Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)]$Operation, [Parameter(Mandatory = $true)][scriptblock]$Executor, [int]$TimeoutOverride = 0)
    if (-not (Test-Path -LiteralPath $Config.GitPath -PathType Leaf)) { return New-DevRunnerResult -ExitCode 127 -ResultStatus "Failed" -StdErr "Git executable not found: $($Config.GitPath)" -Summary "Git unavailable." }
    $rootStep = New-DevRunnerStep -Label "git-root" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "rev-parse", "--show-toplevel") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30
    $rootExecution = Invoke-DevRunnerStep -Step $rootStep -Executor $Executor
    if ($rootExecution.ExitCode -ne 0) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $rootExecution.StdOut -StdErr ("No Git repository at the project root. " + $rootExecution.StdErr) -Summary "Git action blocked." -Commands @($rootExecution.Command) }
    $top = Resolve-DevRunnerFullPath ($rootExecution.StdOut.Trim())
    if (-not [string]::Equals($top, $Config.ProjectRoot, [System.StringComparison]::OrdinalIgnoreCase)) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $rootExecution.StdOut -StdErr "Git repository root is not the project root; refusing to operate on a nested or unrelated repository." -Summary "Git action blocked." -Commands @($rootExecution.Command) }
    $steps = @()
    switch ($Operation.Name) {
        "GitStatus" { $steps = @(New-DevRunnerStep -Label "git-status" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "status", "--short", "--branch") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30) }
        "GitDiff" { $steps = @(New-DevRunnerStep -Label "git-diff" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "diff", "--no-ext-diff", "--") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30) }
        "GitLog" { $steps = @(New-DevRunnerStep -Label "git-log" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "log", "--oneline", "-n", "20") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30) }
        "GitBranch" { $steps = @(New-DevRunnerStep -Label "git-branch" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "branch", "--show-current") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30) }
        "GitFetch" { $steps = @(New-DevRunnerStep -Label "git-fetch" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "fetch", "--prune") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 120) }
        "GitPull" {
            $statusStep = New-DevRunnerStep -Label "git-clean-check" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "status", "--porcelain") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 30
            $statusExecution = Invoke-DevRunnerStep -Step $statusStep -Executor $Executor
            if ($statusExecution.ExitCode -ne 0) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $statusExecution.StdOut -StdErr $statusExecution.StdErr -Summary "Git pull blocked during clean check." -Commands @($statusExecution.Command) }
            if (-not [string]::IsNullOrWhiteSpace($statusExecution.StdOut)) { return New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdOut $statusExecution.StdOut -StdErr "Working tree is not clean; GitPull refuses to overwrite or merge local changes." -Summary "Git pull blocked; working tree is dirty." -Commands @($statusExecution.Command) }
            $steps = @(New-DevRunnerStep -Label "git-pull" -FilePath $Config.GitPath -Arguments @("-C", $Config.ProjectRoot, "pull", "--ff-only") -WorkingDirectory $Config.ProjectRoot -TimeoutSeconds 120)
        }
        default { return New-DevRunnerResult -ExitCode 4 -ResultStatus "Rejected" -StdErr "Unsupported Git action: $($Operation.Name)" }
    }
    $run = Invoke-DevRunnerSteps -Steps $steps -Executor $Executor -StopOnError $true -MaxOutputBytes 400000
    $run.Summary = "$($Operation.Name) completed with exit code $($run.ExitCode)."
    return $run
}

function Invoke-DevRunnerReportAction {
    param([Parameter(Mandatory = $true)]$Config)
    if (-not (Test-Path -LiteralPath $Config.ReportsDirectory -PathType Container)) { return New-DevRunnerResult -ExitCode 0 -StdOut "No reports yet." -Summary "Report directory is empty." }
    $files = @(Get-ChildItem -LiteralPath $Config.ReportsDirectory -Filter "*.json" -File | Sort-Object LastWriteTime -Descending | Select-Object -First 20)
    if ($files.Count -eq 0) { return New-DevRunnerResult -ExitCode 0 -StdOut "No reports yet." -Summary "Report directory is empty." }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($file in $files) {
        try {
            $report = [System.IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json
            $lines.Add(("{0}  {1}  exit={2}  {3}  approval={4}" -f $report.timestampUtc, $report.operation, $report.exitCode, $report.resultStatus, $report.approvalStatus))
        } catch { $lines.Add($file.Name + "  [unreadable report]") }
    }
    return New-DevRunnerResult -ExitCode 0 -StdOut ($lines -join [Environment]::NewLine) -Summary "Recent reports listed."
}

function Read-DevRunnerManifest {
    param([Parameter(Mandatory = $true)][string]$ManifestFile, [Parameter(Mandatory = $true)]$Config, [hashtable]$Registry)
    $path = Resolve-DevRunnerFullPath $ManifestFile
    Assert-DevRunnerPathInside -Path $path -Root $Config.RequestsDirectory -Label "Manifest"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Manifest file not found: $path" }
    $info = Get-Item -LiteralPath $path
    if ($info.Length -gt 65536) { throw "Manifest file is too large." }
    $document = ([System.IO.File]::ReadAllText($path)) | ConvertFrom-Json
    if ([int]$document.schemaVersion -ne 1) { throw "Unsupported manifest schema." }
    $items = @($document.operations)
    if ($items.Count -lt 1) { throw "Manifest contains no operations." }
    if ($items.Count -gt [int]$Config.Limits.maxManifestOperations) { throw "Manifest contains too many operations." }
    $actions = @()
    $seen = @{}
    foreach ($item in $items) {
        if ($null -eq $item) { throw "Manifest operation entry is null." }
        $names = @($item.PSObject.Properties.Name)
        if ($names.Count -ne 1 -or $names[0] -ne "action") { throw "Each manifest operation must contain exactly one action field." }
        $operation = Resolve-DevRunnerOperation -Action ([string]$item.action) -Registry $Registry
        if ($operation.Category -eq "C") { throw "Manifest contains a manual-only operation: $($operation.Name)" }
        if (-not $operation.Implemented) { throw "Manifest contains an unimplemented operation: $($operation.Name)" }
        $key = $operation.Name.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { throw "Manifest contains a duplicate operation: $($operation.Name)" }
        $seen[$key] = $true
        $actions += $operation.Name
    }
    return $actions
}

function Invoke-DevRunnerOperation {
    param(
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)]$Config,
        [hashtable]$Registry,
        [bool]$Approved = $false,
        [switch]$NonInteractive,
        [string]$IntegrityLevel,
        [string]$Container,
        [int]$TimeoutOverride = 0,
        [scriptblock]$ProcessExecutor,
        [string]$ReportDirectory,
        [string]$LogDirectory,
        [string]$RequestSource = "CLI"
    )
    $started = Get-Date
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    if ($null -eq $Config) { $Config = Get-DevRunnerConfig }
    if ($null -eq $Registry) { $Registry = Get-DevRunnerOperationRegistry }
    if ([string]::IsNullOrWhiteSpace($IntegrityLevel)) { $IntegrityLevel = Get-DevRunnerIntegrityLevel }
    if ([string]::IsNullOrWhiteSpace($ReportDirectory)) { $ReportDirectory = $Config.ReportsDirectory }
    if ([string]::IsNullOrWhiteSpace($LogDirectory)) { $LogDirectory = $Config.LogsDirectory }
    if ($null -eq $ProcessExecutor) {
        $ProcessExecutor = { param($Spec) Invoke-DevRunnerProcess -FilePath $Spec.FilePath -ArgumentList $Spec.ArgumentList -WorkingDirectory $Spec.WorkingDirectory -TimeoutSeconds $Spec.TimeoutSeconds -Environment $Spec.Environment -MaxOutputBytes $Config.Limits.maxOutputBytes }
    }
    $operation = $null
    $approval = [pscustomobject]@{ Allowed = $false; Status = "NotRun"; Reason = "" }
    try {
        $operation = Resolve-DevRunnerOperation -Action $Action -Registry $Registry
    } catch {
        $operation = [pscustomobject]@{ Name = $Action; Category = "Unknown"; Implemented = $false; RequiresDocker = $false; RequiresGit = $false; SupportsContainer = $false; Description = "" }
        $result = New-DevRunnerResult -ExitCode 4 -ResultStatus "Rejected" -StdErr $_.Exception.Message -Summary "Operation rejected before execution."
        $watch.Stop()
        $reportPath = $null
        try { $reportPath = Write-DevRunnerArtifacts -Operation $operation -ExitCode $result.ExitCode -ResultStatus $result.ResultStatus -ApprovalStatus "NotRun" -Started $started -DurationMs ([int]$watch.ElapsedMilliseconds) -StdOut $result.StdOut -StdErr $result.StdErr -Commands @() -Summary $result.Summary -IntegrityLevel $IntegrityLevel -RequestSource $RequestSource -MaxReportBytes $Config.Limits.maxReportBytes -ReportDirectory $ReportDirectory -LogDirectory $LogDirectory } catch { Write-Warning ("Report write failed: " + $_.Exception.Message) }
        Write-Host ("Result: " + $result.ResultStatus + " (exit " + $result.ExitCode + ")")
        if ($result.StdErr) { Write-Host $result.StdErr }
        if ($reportPath) { Write-Host ("Report: " + $reportPath) }
        return [pscustomobject]@{ ExitCode = $result.ExitCode; ResultStatus = $result.ResultStatus; ReportPath = $reportPath; Operation = $operation.Name; ApprovalStatus = "NotRun"; StdOut = $result.StdOut; StdErr = $result.StdErr }
    }

    Write-Host ("=== " + $operation.Name + " ===")
    Write-Host ("Category: " + $operation.Category + "  Docker: " + $operation.RequiresDocker + "  Git: " + $operation.RequiresGit)
    Write-Host ("Integrity: " + $IntegrityLevel + "  User: " + (Get-DevRunnerUserIdentity))
    $preview = @(Get-DevRunnerActionPreview -Operation $operation -Config $Config -Container $Container)
    if ($preview.Count -gt 0) { Write-Host "Planned:"; foreach ($line in $preview) { Write-Host ("  " + $line) } }

    if ($operation.Category -eq "C" -or -not $operation.Implemented) {
        $approval = Get-DevRunnerApproval -Operation $operation -Approved:$Approved -NonInteractive:$NonInteractive
        $result = New-DevRunnerResult -ExitCode 3 -ResultStatus "Rejected" -StdErr ("Category " + $operation.Category + " operation is manual-only and was not executed. " + $approval.Reason) -Summary "Operation refused by policy."
        $watch.Stop()
        $reportPath = $null
        try { $reportPath = Write-DevRunnerArtifacts -Operation $operation -ExitCode $result.ExitCode -ResultStatus $result.ResultStatus -ApprovalStatus $approval.Status -Started $started -DurationMs ([int]$watch.ElapsedMilliseconds) -StdOut $result.StdOut -StdErr $result.StdErr -Commands @() -Summary $result.Summary -IntegrityLevel $IntegrityLevel -RequestSource $RequestSource -MaxReportBytes $Config.Limits.maxReportBytes -ReportDirectory $ReportDirectory -LogDirectory $LogDirectory } catch { Write-Warning ("Report write failed: " + $_.Exception.Message) }
        Write-Host ("Result: " + $result.ResultStatus + " (exit " + $result.ExitCode + ")")
        Write-Host $result.StdErr
        if ($reportPath) { Write-Host ("Report: " + $reportPath) }
        return [pscustomobject]@{ ExitCode = $result.ExitCode; ResultStatus = $result.ResultStatus; ReportPath = $reportPath; Operation = $operation.Name; ApprovalStatus = $approval.Status; StdOut = $result.StdOut; StdErr = $result.StdErr }
    }

    if ($operation.RequiresDocker -and -not (Test-DevRunnerDockerEligible $IntegrityLevel)) {
        $result = New-DevRunnerResult -ExitCode 2 -ResultStatus "Blocked" -StdErr ("Docker actions require Medium integrity or higher. Current level: " + $IntegrityLevel + ". Run this runner from an independent ordinary PowerShell window; do not change named-pipe permissions.") -Summary "Docker action blocked by process integrity."
        $watch.Stop()
        $reportPath = $null
        try { $reportPath = Write-DevRunnerArtifacts -Operation $operation -ExitCode $result.ExitCode -ResultStatus $result.ResultStatus -ApprovalStatus "NotRun" -Started $started -DurationMs ([int]$watch.ElapsedMilliseconds) -StdOut $result.StdOut -StdErr $result.StdErr -Commands @() -Summary $result.Summary -IntegrityLevel $IntegrityLevel -RequestSource $RequestSource -MaxReportBytes $Config.Limits.maxReportBytes -ReportDirectory $ReportDirectory -LogDirectory $LogDirectory } catch { Write-Warning ("Report write failed: " + $_.Exception.Message) }
        Write-Host ("Result: " + $result.ResultStatus + " (exit " + $result.ExitCode + ")")
        Write-Host $result.StdErr
        if ($reportPath) { Write-Host ("Report: " + $reportPath) }
        return [pscustomobject]@{ ExitCode = $result.ExitCode; ResultStatus = $result.ResultStatus; ReportPath = $reportPath; Operation = $operation.Name; ApprovalStatus = "NotRun"; StdOut = $result.StdOut; StdErr = $result.StdErr }
    }

    $approval = Get-DevRunnerApproval -Operation $operation -Approved:$Approved -NonInteractive:$NonInteractive
    if (-not $approval.Allowed) {
        $result = New-DevRunnerResult -ExitCode 5 -ResultStatus "Rejected" -StdErr $approval.Reason -Summary "Operation not approved."
        $watch.Stop()
        $reportPath = $null
        try { $reportPath = Write-DevRunnerArtifacts -Operation $operation -ExitCode $result.ExitCode -ResultStatus $result.ResultStatus -ApprovalStatus $approval.Status -Started $started -DurationMs ([int]$watch.ElapsedMilliseconds) -StdOut $result.StdOut -StdErr $result.StdErr -Commands @() -Summary $result.Summary -IntegrityLevel $IntegrityLevel -RequestSource $RequestSource -MaxReportBytes $Config.Limits.maxReportBytes -ReportDirectory $ReportDirectory -LogDirectory $LogDirectory } catch { Write-Warning ("Report write failed: " + $_.Exception.Message) }
        Write-Host ("Result: " + $result.ResultStatus + " (exit " + $result.ExitCode + ")")
        Write-Host $result.StdErr
        if ($reportPath) { Write-Host ("Report: " + $reportPath) }
        return [pscustomobject]@{ ExitCode = $result.ExitCode; ResultStatus = $result.ResultStatus; ReportPath = $reportPath; Operation = $operation.Name; ApprovalStatus = $approval.Status; StdOut = $result.StdOut; StdErr = $result.StdErr }
    }

    $result = $null
    try {
        switch ($operation.Name) {
            "Status" { $result = Invoke-DevRunnerStatusAction -Config $Config -IntegrityLevel $IntegrityLevel }
            "Diagnostics" { $result = Invoke-DevRunnerDiagnosticsAction -Config $Config -Executor $ProcessExecutor -IntegrityLevel $IntegrityLevel }
            "Test" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "ValidateDataset" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "PipCheck" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "InstallRequirements" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "Train" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "Streamlit" { $result = Invoke-DevRunnerPythonAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "DockerCheck" { $result = Invoke-DevRunnerDockerCheckAction -Config $Config -Executor $ProcessExecutor -IntegrityLevel $IntegrityLevel }
            "DockerLogs" { $result = Invoke-DevRunnerDockerLogsAction -Config $Config -Executor $ProcessExecutor -Container $Container -TimeoutOverride $TimeoutOverride }
            "ObscuraInspect" { $result = Invoke-DevRunnerObscuraInspectAction -Config $Config -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "ObscuraPull" { $result = Invoke-DevRunnerObscuraPullAction -Config $Config -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "BrowserSmoke" { $result = Invoke-DevRunnerBrowserSmokeAction -Config $Config -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitStatus" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitDiff" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitLog" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitBranch" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitFetch" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "GitPull" { $result = Invoke-DevRunnerGitAction -Config $Config -Operation $operation -Executor $ProcessExecutor -TimeoutOverride $TimeoutOverride }
            "Report" { $result = Invoke-DevRunnerReportAction -Config $Config }
            default { $result = New-DevRunnerResult -ExitCode 4 -ResultStatus "Rejected" -StdErr "No implementation is registered for this action." }
        }
    } catch {
        $result = New-DevRunnerResult -ExitCode 1 -ResultStatus "Failed" -StdErr ("Unhandled runner error: " + $_.Exception.Message) -Summary "Operation failed with an internal error."
    }
    if ($null -eq $result) { $result = New-DevRunnerResult -ExitCode 1 -ResultStatus "Failed" -StdErr "Operation returned no result." }
    $watch.Stop()
    $reportPath = $null
    try { $reportPath = Write-DevRunnerArtifacts -Operation $operation -ExitCode $result.ExitCode -ResultStatus $result.ResultStatus -ApprovalStatus $approval.Status -Started $started -DurationMs ([int]$watch.ElapsedMilliseconds) -StdOut $result.StdOut -StdErr $result.StdErr -Commands $result.Commands -Summary $result.Summary -IntegrityLevel $IntegrityLevel -RequestSource $RequestSource -MaxReportBytes $Config.Limits.maxReportBytes -ReportDirectory $ReportDirectory -LogDirectory $LogDirectory } catch { Write-Warning ("Report write failed: " + $_.Exception.Message) }
    if (-not [string]::IsNullOrWhiteSpace($result.StdOut)) { Write-Host $result.StdOut }
    if (-not [string]::IsNullOrWhiteSpace($result.StdErr)) { Write-Host "STDERR:"; Write-Host $result.StdErr }
    Write-Host ("Result: " + $result.ResultStatus + " (exit " + $result.ExitCode + ")")
    if ($reportPath) { Write-Host ("Report: " + $reportPath) }
    return [pscustomobject]@{ ExitCode = $result.ExitCode; ResultStatus = $result.ResultStatus; ReportPath = $reportPath; Operation = $operation.Name; ApprovalStatus = $approval.Status; StdOut = $result.StdOut; StdErr = $result.StdErr }
}

function Invoke-DevRunnerCli {
    param(
        [string]$Action = "",
        [string]$ManifestFile = "",
        [bool]$Approved = $false,
        [switch]$NonInteractive,
        [int]$TimeoutOverride = 0,
        [string]$Container = ""
    )
    $config = Get-DevRunnerConfig
    $registry = Get-DevRunnerOperationRegistry
    $integrity = Get-DevRunnerIntegrityLevel
    if ($TimeoutOverride -lt 0 -or $TimeoutOverride -gt 86400) { throw "TimeoutOverride must be between 0 and 86400 seconds." }
    if (-not [string]::IsNullOrWhiteSpace($ManifestFile)) {
        if (-not [string]::IsNullOrWhiteSpace($Action)) { throw "-Action and -ManifestFile are mutually exclusive." }
        if (-not [string]::IsNullOrWhiteSpace($Container)) { throw "-Container cannot be used with a manifest." }
        if ($TimeoutOverride -gt 0) { throw "-TimeoutSeconds cannot be used with a manifest." }
        $actions = @(Read-DevRunnerManifest -ManifestFile $ManifestFile -Config $config -Registry $registry)
        $last = 0
        foreach ($name in $actions) {
            $outcome = Invoke-DevRunnerOperation -Action $name -Config $config -Registry $registry -Approved:$Approved -NonInteractive:$NonInteractive -IntegrityLevel $integrity -ReportDirectory $config.ReportsDirectory -LogDirectory $config.LogsDirectory -RequestSource ("Manifest:" + $ManifestFile)
            $last = $outcome.ExitCode
            if ($last -ne 0) { break }
        }
        return $last
    }
    if ([string]::IsNullOrWhiteSpace($Action)) { $Action = "Status" }
    if (-not [string]::IsNullOrWhiteSpace($Container)) {
        $named = Resolve-DevRunnerOperation -Action $Action -Registry $registry
        if ($named.Name -ne "DockerLogs") { throw "-Container is only valid with DockerLogs." }
    }
    $outcome = Invoke-DevRunnerOperation -Action $Action -Config $config -Registry $registry -Approved:$Approved -NonInteractive:$NonInteractive -IntegrityLevel $integrity -Container $Container -TimeoutOverride $TimeoutOverride -ReportDirectory $config.ReportsDirectory -LogDirectory $config.LogsDirectory -RequestSource "CLI"
    return $outcome.ExitCode
}

Export-ModuleMember -Function @(
    "Resolve-DevRunnerFullPath",
    "Test-DevRunnerPathInside",
    "Assert-DevRunnerPathInside",
    "Get-DevRunnerConfig",
    "Get-DevRunnerOperationRegistry",
    "Resolve-DevRunnerOperation",
    "Parse-DevRunnerIntegrityLevel",
    "Get-DevRunnerIntegrityLevel",
    "Test-DevRunnerDockerEligible",
    "ConvertTo-DevRunnerArgumentString",
    "Limit-DevRunnerText",
    "Protect-DevRunnerText",
    "Invoke-DevRunnerProcess",
    "New-DevRunnerResult",
    "Get-DevRunnerApproval",
    "Get-DevRunnerActionPreview",
    "Test-DevRunnerPort",
    "Assert-DevRunnerContainerName",
    "Test-DevRunnerFileHasLowIntegrity",
    "Get-DevRunnerMediumPython",
    "Test-DevRunnerObscuraImage",
    "Invoke-DevRunnerSteps",
    "Read-DevRunnerManifest",
    "Invoke-DevRunnerOperation",
    "Invoke-DevRunnerCli"
)