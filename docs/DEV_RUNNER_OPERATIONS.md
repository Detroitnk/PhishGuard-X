# Development Runner Operations

## Before every session

1. Open an ordinary Windows PowerShell 5.1 window. Do not use "Run as
   administrator."
2. Change to the project root.
3. Confirm the runner and venv exist:

```powershell
cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
Test-Path .\tools\devrunner\PhishGuard-X-DevRunner.ps1
Test-Path .\phishguard-ai-main\.venv\Scripts\python.exe
```

4. For Docker work, confirm Docker Desktop is running with
   `docker version` and `docker context show`.

Run commands from that window. The DeepAI Code agent cannot start a
Medium-integrity runner directly; it prepares files, reports, and manifests,
and the human runs them.

## Command pattern

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action <Action> [-Approve] [-NonInteractive] [-TimeoutSeconds <n>] [-Container <runner-owned-name>]
```

`-ExecutionPolicy Bypass` is per-process only. Omit it if local policy permits
the script. Do not change machine policy.

## Read-only operations (category A)

### Status

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Status
```

Shows project root, app root, Python path, presence of Git/Docker, user,
integrity, ports, and directory state. It does not contact Docker.

### Diagnostics

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Diagnostics
```

Checks Windows build, identity/integrity, Python version, Git version, Docker
client/server, disk free space, project directories, and configured ports.
Docker checks are skipped with a note at Low integrity. Read-only.

### Project tests

```powershell
# all 26 project tests
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Test

# dataset tests only (8)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ValidateDataset

# dependency consistency only
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action PipCheck
```

Python unittest writes its normal output to stderr; the runner preserves it
and still uses the process exit code. A successful unittest run can display a
`STDERR:` section. In this Windows sandbox, Python may print a `WinError 5`
tempfile-cleanup traceback after `OK`; the tests and exit code remain successful.

### Reports

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Report
```

Lists recent reports with timestamp, action, exit code, result, and approval.
It does not execute a command.

### Git read-only

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitStatus
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitDiff
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitLog
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitBranch
```

The project currently has no Git repository at its root. `GitStatus` and the
other Git actions return `Blocked (exit 2)` until one exists. That is expected;
the runner does not initialize a repository or simulate Git output.

## Docker read-only operations

These require Medium-or-higher integrity. Start from ordinary PowerShell.

### DockerCheck

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck
```

Runs:

```text
docker version
docker info
docker context show
docker ps -a --format ...
docker image ls --format ...
```

It requires a `Server:` section in `docker version` and a successful `docker
info`. Without a reachable server it returns `Blocked (exit 2)` and does not
pretend Docker is available.

If the result says `Docker actions require Medium integrity or higher`, the
runner was started at Low integrity. That is the expected agent boundary.
Open a normal PowerShell window; do not edit the Docker named-pipe ACL.

### DockerLogs

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerLogs -Container phishguard-obscura-abc123
```

Only names beginning with `phishguard-obscura-` or `phishguard-devrunner-` are
accepted. `Hi.Events`, `Redis`, and `PostgreSQL` are rejected case-insensitively.
The command is read-only: `docker logs --tail 200 --timestamps`.

## Obscura

Pinned image:

```text
h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
```

### Inspect without pulling

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraInspect
```

Verifies local architecture `amd64`, OS `linux`, and repository digest. It does
not pull or run a container.

### Pull and verify (category B)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraPull
```

The operator must answer `yes` (or pass `-Approve`). The runner pulls the index
digest, tags `0.2.7` and `latest`, then inspects the image. If the digest, OS, or
architecture does not match, it reports a failure and does not claim success.

### Controlled browser smoke (category B)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke
```

First verifies the pinned image. Then runs the stdlib-only harness with the
unlabeled base Python 3.12 selected from the venv's `pyvenv.cfg`:

```text
C:\Users\...\Programs\Python\Python312\python.exe tests/manual_browser_smoke.py
```

The harness prints `Python executable:`; require the base path shown above,
not `.venv\Scripts\python.exe`. The project tree inherits a Low label, so the venv launcher would make the
child Low even from the Medium runner. Raising that label needs administrator
`SeRelabelPrivilege`; the runner avoids it instead. The harness receives the
validated absolute Docker path through `PHISHGUARD_OBSCURA_DOCKER`; there is no
`PATH` override. It serves five local fixtures on `127.0.0.1` and runs seven
controlled cases. It does not load public or malicious sites. A disposable
`--rm` container is used. After the run, check that no
`phishguard-obscura-*` container remains.

Do not claim live Obscura success until `DockerCheck`, `ObscuraInspect`, and
`BrowserSmoke` have all succeeded in a real Medium-integrity session. The
offline test suite uses mocks and is not live evidence.

## State-changing operations (category B)

Each requires interactive `yes` or `-Approve`. Read the preview before approving.

### Train

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Train
```

Runs `train.py` in the venv and overwrites model artifacts under
`phishguard-ai-main/artifacts/`. Re-run the project tests afterward if you need
fresh evidence. The previously recorded Phase 1 metrics remain the reference
until a new run is evaluated.

### Streamlit

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Streamlit
```

Starts the app on `127.0.0.1:8501` in the foreground. It blocks until stopped or
until the runner timeout (300 seconds). Use a separate window for the browser.

### InstallRequirements

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action InstallRequirements
```

Runs `python -m pip install -r requirements.txt` in the venv. Review
`requirements.txt` first. This changes the venv; the runner does not use system
Python.

### GitFetch / GitPull

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitFetch -Approve
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action GitPull -Approve
```

`GitPull` refuses a dirty working tree (status porcelain non-empty) and uses
`pull --ff-only`. It does not force, reset, rebase, or push.

## Manifests

Create a JSON file under `tools/devrunner/requests/`:

```json
{
  "schemaVersion": 1,
  "operations": [
    { "action": "Status" },
    { "action": "Diagnostics" },
    { "action": "DockerCheck" },
    { "action": "Test" }
  ]
}
```

Run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -ManifestFile .\tools\devrunner\requests\task-manifest.example.json
```

Rules:

- maximum 32 operations;
- one `action` field per entry;
- no commands, paths, environment variables, or approvals;
- no duplicate actions;
- no category C;
- stop at the first non-zero result.

Category B entries still require `-Approve` or an interactive `yes` per
operation. A manifest is not an authorization token.

## Exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success. |
| `2` | Blocked: Docker unavailable/Low integrity, missing image, blocked port, dirty Git tree, no repository. |
| `3` | Rejected category C or unimplemented action. |
| `4` | Invalid action/config/parameter/path/container. |
| `5` | Approval denied. |
| `124` | Timeout. |
| other | Native child process exit code. |

## Reports and audit evidence

Each operation writes `tools/devrunner/reports/<timestamp>-<action>.json`.
Fields include operation, timestamps, user, integrity, working directory,
category, approval status, request source, exit code, duration, result, summary,
capped stdout/stderr, and command records.

Each operation appends a JSONL summary to
`tools/devrunner/logs/devrunner-YYYYMMDD.jsonl`. Use `-Action Report` to see
recent reports without opening files.

Treat a report as evidence only if it records a real run. Do not edit reports
to turn a blocked offline test into a live success.

## Live acceptance procedure

Run this from an ordinary PowerShell window, in order:

1. `Status` — confirm integrity is `Medium` (or the normal interactive level).
2. `Test-DevRunner.ps1` — all 17 offline acceptance tests pass.
3. `DockerCheck` — Docker server and context are reachable.
4. `ObscuraInspect` — if the image is already present, verify digest/arch/OS.
5. `ObscuraPull -Approve` — only if the image is absent or needs the pinned
   digest; verify the post-pull report.
6. `BrowserSmoke -Approve` — seven controlled cases; capture the report.
7. `Test` — regression suite after the runtime integration.
8. Check `docker ps -a` for no remaining `phishguard-obscura-*` container.
9. Check the protected containers individually and record only what the final
   output actually shows. In the accepted Phase 2 run the filtered output showed
   `Redis` only; `Hi.Events` and `PostgreSQL` were not individually verified,
   so do not infer that all three were healthy.

Record the report paths and actual command output. The agent cannot perform
this step for you at Medium integrity.

## Troubleshooting

| Result | Cause | Resolution |
| --- | --- | --- |
| `Blocked` + Low integrity | Agent or Low process launched the runner. | Start from ordinary PowerShell; do not alter pipe ACLs. |
| `Blocked` + Docker server | Docker Desktop stopped or engine unavailable. | Start Docker Desktop normally; rerun `DockerCheck`. |
| `Blocked` + no Git repository | Root has no `.git`. | Attach/init a repository if Git operations are required. |
| `Rejected` exit `3` | Category C. | Stop; it is prohibited by design. |
| `Rejected` exit `5` | Category B without approval. | Review preview and answer `yes` or use `-Approve`. |
| `Invalid` exit `4` | Bad action, manifest, timeout, path, or container. | Fix input; do not add a bypass. |
| Timeout `124` | Operation exceeded its configured timeout. | Inspect report and Docker for orphaned processes/containers. |
| `Unknown or unsupported action` | Typo or unlisted action. | Use an allowlisted name. |

## Rules of operation

- Never run the whole toolchain as Administrator to make Docker work.
- Never disable Defender or UAC.
- Never change Docker named-pipe permissions or expose the API over TCP.
- Never stop or delete `Hi.Events`, `Redis`, or `PostgreSQL`.
- Never add a generic command action to the runner.
- Never put credentials in a manifest or command line.
- Approve only the exact operation you reviewed.