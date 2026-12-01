# PhishGuard X Development Runner

A PowerShell 5.1 development runner that executes only an allowlisted set of
PhishGuard X operations. It is launched manually from an ordinary PowerShell
window. It is not a service, scheduled task, elevation helper, or remote
execution endpoint.

## Why it exists

Docker Desktop exposes its engine through a Windows named pipe. The interactive
user normally runs at Medium integrity, which can open that pipe. The DeepAI
Code process runs at Low integrity, so Windows mandatory integrity control
denies the read/write pipe open even though the pipe DACL allows the user.

This runner is the supported boundary: the human launches it from ordinary
Medium-integrity PowerShell, and the runner performs approved operations. Do
not fix the mismatch by disabling Defender or UAC, changing named-pipe
permissions, running everything as Administrator, exposing the Docker API over
TCP, or granting the agent unrestricted access.

## Safety model

- Operations come from a hardcoded policy and a JSON mirror that is validated
  against it. JSON supplies metadata only; it cannot supply commands or
  executable paths.
- Category A operations are automatic. Category B operations require `-Approve`
  or an interactive `yes`. Category C operations are always refused.
- Child processes use fixed executable paths and argument arrays. The runner
  does not use `Invoke-Expression` or a shell command string.
- Every child process has a timeout, an output-byte cap, an exit code, and
  credential redaction before logging.
- Python is the project virtual-environment interpreter for app, test, ML,
  pip, and training actions. The stdlib-only `BrowserSmoke` instead launches
  the unlabeled base Python 3.12 recorded in `pyvenv.cfg`, because the
  Low-labeled venv launcher cannot preserve the runner's Medium child token.
  The path is fixed; there is no arbitrary system-Python fallback.
- Docker operations are read-only except the approved image pull and the
  approved controlled smoke test. Existing `Hi.Events`, `Redis`, and
  `PostgreSQL` containers are never stopped, removed, or modified.
- Only runner-owned container names matching
  `phishguard-(obscura|devrunner)-...` may be used with `DockerLogs`.
- Reports and logs are JSON/JSONL under `tools/devrunner/`.

## Files

```text
tools/devrunner/
  PhishGuard-X-DevRunner.ps1   entry point
  config.json                  local paths, timeouts, ports, pinned image
  operations.json              operation metadata mirrored to hardcoded policy
  modules/DevRunner.psm1       policy, process, approval, report, actions
  requests/                    task manifests (JSON, action names only)
  reports/                     generated JSON reports
  logs/                        generated JSONL audit logs
  tests/Test-DevRunner.ps1     offline acceptance tests
```

## Requirements

- Windows 10/11 with Windows PowerShell 5.1.
- The project virtual environment at
  `phishguard-ai-main\.venv\Scripts\python.exe`.
- Git at `C:\Program Files\Git\cmd\git.exe` for Git actions.
- Docker Desktop at the configured path for Docker actions. Docker Desktop
  must be running.
- No installation, administrator rights, new service, or scheduled task is
  required.

## Setup and verification

There is no installer. The repository already contains the runner. Verify it
from an ordinary PowerShell window (not an elevated one):

```powershell
cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
```

`-ExecutionPolicy Bypass` applies only to that child process. It does not
change the machine or user execution policy. If your policy already permits
the script, omit the flag.

## Basic use

```powershell
# Read-only local status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Status

# Full read-only diagnostics
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Diagnostics

# Project tests through the venv
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Test

# Docker client/server check (Medium integrity required)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck
```

`-NonInteractive` is available for scripts. It never prompts; a category B
action without `-Approve` is denied. Do not pass `-Approve` to a batch of
operations unless you have reviewed each planned command.

## Actions

| Action | Category | Purpose |
| --- | --- | --- |
| `Status` | A | Local paths, tool presence, identity, integrity. |
| `Diagnostics` | A | Windows, Python, Git, Docker, disk, directories, ports. |
| `Test` | A | Run all project unit tests with the venv. |
| `ValidateDataset` | A | Run dataset validation tests only. |
| `PipCheck` | A | `pip check`; does not install. |
| `DockerCheck` | A | Read-only `docker version/info/context/ps/image ls`. |
| `DockerLogs` | A | Tail logs from a runner-owned container only. |
| `ObscuraInspect` | A | Verify local Obscura digest, OS, architecture. |
| `GitStatus` | A | Git status at the project root. |
| `GitDiff` | A | Unstaged diff. |
| `GitLog` | A | Last 20 commits. |
| `GitBranch` | A | Current branch. |
| `Report` | A | Summarize recent JSON reports. |
| `Train` | B | Retrain and overwrite model artifacts. |
| `Streamlit` | B | Start the app on `127.0.0.1:8501`. |
| `InstallRequirements` | B | Install requirements into the venv. |
| `ObscuraPull` | B | Pull the pinned image and verify it. |
| `BrowserSmoke` | B | Seven controlled Obscura cases. |
| `GitFetch` | B | Fetch remote refs. |
| `GitPull` | B | Fast-forward pull only, from a clean tree. |

Category C names (`DockerPrivileged`, `DockerHostNetwork`,
`DockerSocketMount`, `DeleteProject`, `GitResetHard`, `GitPushForce`,
`SecurityModify`, `AdminShell`) are listed so they are rejected explicitly.
They have no implementation.

## Docker access

Run Docker actions from an independent ordinary PowerShell window. The runner
checks its own integrity level before contacting Docker:

- `Low` or `Unknown`: Docker actions return exit `2` (Blocked) without contact.
- `Medium`, `High`, or `System`: Docker actions are allowed after the normal
  category check.

The DeepAI Code agent itself runs at Low integrity. It cannot directly launch
this Medium-integrity runner. It can prepare a manifest and reports, but the
human must start the runner. Do not change the Docker named-pipe ACL to make
the agent work; that would weaken the security boundary.

`DockerCheck` is read-only. `ObscuraPull` is the only image-changing action.
`BrowserSmoke` starts disposable `--rm` Obscura containers through the existing
Python adapter. It selects the unlabeled base Python 3.12 from the venv
`pyvenv.cfg` because the project tree inherits a Low label; app, tests, ML,
pip, and training still use the venv. The adapter uses `--read-only`, non-root
user, dropped capabilities, `no-new-privileges`, PID/memory/CPU limits, and a
tmpfs. It is not a complete egress firewall; the Docker bridge still provides
network access.

## Obscura

The image is pinned to:

```text
h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
```

`ObscuraPull` pulls that index digest, tags `0.2.7` and `latest`, then verifies
the architecture, OS, and repository digest. `ObscuraInspect` verifies an
existing image. `BrowserSmoke` refuses to run unless the image verifies.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraInspect
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraPull -Approve
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve
```

The recorded Medium-integrity run passed **7/7** `BrowserSmoke` cases
(exit 0) against the pinned image. See
`../../docs/PHASE_2_STATUS.md` and
`reports/20261125-024910-541-BrowserSmoke.json`. The offline runner tests
still use mocks and are not a substitute for that live evidence.

## Manifests

A manifest is a JSON list of allowlisted action names. It cannot contain
commands, paths, environment variables, or approvals. Duplicate actions,
category C actions, unknown fields, and paths outside `requests/` are rejected.

```json
{
  "schemaVersion": 1,
  "operations": [
    { "action": "Diagnostics" },
    { "action": "DockerCheck" },
    { "action": "Test" }
  ]
}
```

Run it with:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -ManifestFile .\tools\devrunner\requests\task-manifest.example.json
```

Category B entries still require `-Approve` or an interactive `yes`. The
runner stops at the first non-zero result.

## Reports and logs

Each operation writes a JSON report with: operation, UTC/local timestamp, user,
integrity level, working directory, category, approval status, request source,
exit code, duration, result status, summary, capped stdout/stderr, and command
audit records. A JSONL entry is appended to a daily log.

Generated files are ignored by Git. The directories retain `.gitkeep` files.

## Acceptance tests

Run the 17 offline tests with Windows PowerShell 5.1:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
```

The tests cover PowerShell compatibility, venv paths, path escape, approval
categories, timeout and exit-code preservation, output caps and redaction,
report structure, invalid actions, all eight Category C refusals, Low-integrity
Docker blocking, Docker unavailable/available mocks, container protection,
Obscura verification, pinned pull and direct inspect, browser preflight, all six
Git actions and no-repository gating, the fixed Category B Python commands,
manifest validation, and source allowlist checks.

## Uninstall

Stop using the script and delete `tools/devrunner/`. No service, scheduled task,
registry value, firewall rule, UAC setting, Defender setting, or Docker named
pipe permission is installed or changed. Generated reports and logs are inside
that directory. Do not delete project data or the Obscura image unless you
intend to.

## Limitations

- It does not make the Low-integrity agent able to use Docker. A human must
  launch it from Medium integrity.
- In this Windows sandbox, Python can print a `WinError 5` tempfile-cleanup
  traceback after `OK`; the tests and exit code remain successful.
- It is not a security boundary against a malicious local user who can edit
  the scripts or config while the runner is running.
- Path containment is lexical. A pre-existing junction or symlink inside the
  workspace is not followed with a handle-based real-path check.
- Timeout kills the direct child process; it does not use a Windows Job Object
  to guarantee termination of every grandchild.
- The Docker bridge is not an egress firewall. The Obscura adapter constrains
  the container but does not prove network isolation.
- The offline tests use mocks. The separate live Medium-integrity run is recorded in `../../docs/PHASE_2_STATUS.md`.
- The pinned architecture is amd64/Linux; ARM hosts need a separately verified
  digest.