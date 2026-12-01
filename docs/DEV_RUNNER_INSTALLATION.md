# Development Runner Installation

## What is installed

Nothing is installed system-wide. `tools/devrunner/` is a set of scripts,
configuration, and test files in the repository. There is no MSI, service,
scheduled task, registry entry, firewall rule, or auto-start item.

The runner writes generated reports and logs under its own directory. It does
not modify the project virtual environment unless the operator explicitly
approves `InstallRequirements`.

## Prerequisites

| Requirement | Expected value |
| --- | --- |
| Windows PowerShell | 5.1 (`Desktop` edition) |
| Python | `phishguard-ai-main\.venv\Scripts\python.exe` |
| Git | `C:\Program Files\Git\cmd\git.exe` |
| Docker CLI | `C:\Users\gurja\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe` |
| Docker Desktop | Running, context `desktop-linux` |
| Project root | `C:\Users\gurja\Desktop\Machine\PhishGuard-X` |

Paths are in `tools/devrunner/config.json`. If your installation uses different
paths, update the config deliberately. Do not point Python at a system
interpreter or Docker at a remote TCP endpoint.

## No elevation required

Start the runner from an ordinary PowerShell window. Do not use "Run as
administrator" and do not create a scheduled task that runs it elevated. The
runner only needs the user's normal Medium-integrity token to reach Docker
Desktop's local named pipe.

## Verify the files

From the project root:

```powershell
Get-ChildItem .\tools\devrunner -Recurse | Select-Object FullName
Get-Content .\tools\devrunner\config.json -Raw | ConvertFrom-Json | Out-Null
```

Expected top-level files:

```text
PhishGuard-X-DevRunner.ps1
config.json
operations.json
modules\DevRunner.psm1
requests\task-manifest.example.json
tests\Test-DevRunner.ps1
README.md
```

## Verify PowerShell and the venv

```powershell
$PSVersionTable.PSVersion
$PSVersionTable.PSEdition
Test-Path .\phishguard-ai-main\.venv\Scripts\python.exe
.\phishguard-ai-main\.venv\Scripts\python.exe --version
```

`PSEdition` must be `Desktop` and the major version must be `5`. Python must
report 3.12.x from the project venv; the runner rejects anything else.

## Verify the runner without Docker

Run the offline acceptance suite first. It does not need Docker or network
access and it does not run project training:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
```

Expected final line: `Tests: 17  Passed: 17  Failed: 0` and exit code `0`.

Then run read-only local status:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Status
```

Expected: `Result: Success (exit 0)` and a JSON report path.

## Execution policy

`-ExecutionPolicy Bypass` on the `powershell.exe` command line applies only to
that process. It does not change machine or user policy. If your existing
policy already permits signed or local scripts, omit the flag.

Do not change the machine-wide execution policy just to run this tool. If the
policy blocks the script, use a per-process bypass with the human operator's
knowledge, or ask the administrator responsible for the policy.

## Docker Desktop check

Docker Desktop must be running and the current user must be able to use it
normally:

```powershell
docker version
docker context show
```

Then, from the same ordinary PowerShell window:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck
```

If it returns `Blocked (exit 2)` with a Low-integrity message, the runner was
started by the agent or from a Low-integrity process. Open a normal PowerShell
window and try again. Do not change the Docker pipe ACL.

## Verify the scheduled examples

These are optional; they do not modify the machine:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -ManifestFile .\tools\devrunner\requests\task-manifest.example.json
```

The example manifest contains only category A actions. A category B manifest
entry still needs `-Approve` or an interactive `yes`.

## Updating

Replace the files in `tools/devrunner/` and run the acceptance suite again. The
runner validates `operations.json` against its hardcoded policy at startup; a
partial update fails closed instead of silently accepting a different category.

## Uninstall

1. Close any runner window and stop any Streamlit/browser session it started.
2. Remove `tools/devrunner/` if you no longer want the runner.
3. Optionally remove generated reports/logs inside that directory first if you
   need to retain audit evidence.

There is no service to unregister, scheduled task to delete, registry key to
remove, firewall rule to revert, or Docker pipe permission to restore. No
Windows security setting was changed by the runner.

Do not delete `phishguard-ai-main/`, the dataset, model artifacts, or the
Obscura image unless you intend to; those are project assets.

## Troubleshooting

| Symptom | Meaning | Action |
| --- | --- | --- |
| `Unknown or unsupported action` / exit `4` | Action is not allowlisted. | Use an action from the README; do not add free-form commands. |
| Exit `3`, `ManualOnly` | Category C. | Stop. It is intentionally unimplemented. |
| Exit `5`, `Denied` | Category B without approval. | Review the preview, then use `-Approve` or answer `yes`. |
| `Docker actions require Medium integrity` / exit `2` | Started at Low integrity. | Start from ordinary PowerShell; do not modify pipe ACLs. |
| `Docker server is not reachable` / exit `2` | Docker Desktop is stopped or the engine is unavailable. | Start Docker Desktop normally; rerun `DockerCheck`. |
| `Python executable not found` | Venv missing or config path wrong. | Recreate `phishguard-ai-main\.venv` and update config only if intentional. |
| `Git repository not found` | Project root is not a Git worktree. | Initialize/attach a repository; Git actions are not silently simulated. |
| Manifest rejected | Duplicate, unknown, category C, or outside `requests/`. | Fix the JSON; do not bypass validation. |
| Report missing | The runner failed before report creation. | Check the console error and the daily JSONL log. |

## Security reminder

Installation must not change Defender, UAC, firewall, named-pipe permissions,
service configuration, or account privileges. If a step asks for those, it is
outside this runner's design and should be refused.