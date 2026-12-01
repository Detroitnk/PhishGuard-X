# Development Runner Security

## Scope

This document describes the security properties and residual risks of
`tools/devrunner/`. It is a local developer convenience, not a hardened
multi-user service. It deliberately does not change Windows security policy or
Docker Desktop configuration.

## Core invariants

1. No operation is accepted unless it exists in the hardcoded policy and the
   JSON mirror matches the policy exactly.
2. Category C operations are refused even with `-Approve`.
3. Category B operations require `-Approve` or a typed interactive `yes`.
4. Docker operations are refused at Low or Unknown integrity without contacting
   Docker.
5. Processes use fixed executable paths and argument arrays, not shell strings.
6. Pip actions (`PipCheck`, `InstallRequirements`) always use the project virtual-environment
   interpreter. `BrowserSmoke`, `Streamlit`, `Test`, `ValidateDataset`, and `Train`
   automatically use the `.venv` interpreter when unlabeled, and switch to the
   unlabeled base Python 3.12 from `pyvenv.cfg` (with `PYTHONNOUSERSITE=1` and
   `PYTHONPATH` pinned to `.venv\Lib\site-packages`) when `.venv\Scripts\python.exe`
   inherits a Windows Low label. The resolver accepts only an existing, rooted
   `python.exe` outside the project and never elevates privileges or edits ACLs.
7. Existing `Hi.Events`, `Redis`, and `PostgreSQL` containers are protected from
   `DockerLogs`; no runner operation can stop, remove, or modify them.
8. No operation disables Defender, changes UAC, edits the Docker named-pipe
   ACL, exposes Docker over TCP, runs a privileged container, or uses host
   networking or a Docker-socket mount.
9. No service, scheduled task, firewall rule, or registry change is installed.
10. Reports and logs are written under the workspace and are ignored by Git.

## Integrity-level boundary

DeepAI Code runs at Low integrity (`S-1-16-4096`). The interactive user is
normally Medium (`S-1-16-8192`). Docker Desktop's engine pipe is protected by
mandatory integrity control; a Low process cannot open it for read/write even
when the DACL grants the user access.

The runner therefore checks the current process integrity:

| Integrity | Docker actions |
| --- | --- |
| Low | Blocked with exit `2`; no Docker contact. |
| Unknown | Blocked with exit `2`. |
| Medium | Allowed after category/approval checks. |
| High | Allowed after category/approval checks. |
| System | Allowed after category/approval checks. |

This is a deliberate boundary, not a bug. The agent cannot elevate itself by
launching a child; a Low process creates a Low child. The human must open an
ordinary PowerShell window and start the runner there. Do not "fix" the
blocked result by weakening the pipe ACL or running the agent as Administrator.

## Approval model

| Category | Meaning | Approval | Examples |
| --- | --- | --- | --- |
| A | Read-only or local verification. | Automatic. | `Status`, `Diagnostics`, `Test`, `DockerCheck`, `DockerLogs`, `GitStatus`, `Report`. |
| B | Changes local state, starts a local server, installs packages, pulls an image, or runs a disposable smoke. | `-Approve` or interactive `yes`. | `Train`, `Streamlit`, `InstallRequirements`, `ObscuraPull`, `BrowserSmoke`, `GitFetch`, `GitPull`. |
| C | Prohibited or manual-only and unimplemented. | Never. | `DockerPrivileged`, `DockerHostNetwork`, `DockerSocketMount`, `DeleteProject`, `GitResetHard`, `GitPushForce`, `SecurityModify`, `AdminShell`. |

Approval is an accidental-change guard. A user who can run the script and type
`-Approve` has consented; approval is not a defense against a malicious local
user who can edit the script or config.

## Process execution

`Invoke-DevRunnerProcess` uses `System.Diagnostics.ProcessStartInfo`:

- `UseShellExecute = $false`;
- explicit executable path;
- `ArgumentList` converted with a Windows quoting helper;
- no `Invoke-Expression`, `cmd /c`, or free-form command text;
- redirected stdout/stderr;
- bounded wait and `Kill()` on timeout;
- exit code preserved; timeout reported as `124`;
- UTF-8 output capped at `config.limits.maxOutputBytes`;
- credential patterns redacted before stdout/stderr are stored.

`DockerLogs` accepts only container names that start with a configured runner
prefix and rejects the protected names case-insensitively. The container name
becomes one quoted argument; it cannot become a second command.

## Docker operations

Allowed Docker subcommands are fixed in code: `version`, `info`, `context show`,
`ps`, `image ls`, `image inspect`, `logs`, `pull`, and `tag`. There is no
generic run/exec/stop/remove/kill/Compose/push operation.

`ObscuraPull` pulls an index digest, tags only the fixed Obscura image, and
verifies architecture, OS, and repository digest. `BrowserSmoke` invokes the
existing Python adapter. The adapter starts a disposable container with:

```text
--rm --read-only --user 65532:65532 --cap-drop=ALL
--security-opt=no-new-privileges --pids-limit=128
--memory=4g --cpus=2 --tmpfs /tmp
```

The adapter validates the target URL, applies a timeout, and removes the
container on exit. It does not mount the project, the Docker socket, or host
directories. The container can still reach the Docker bridge network; this is
not a complete egress firewall.

## Path and manifest controls

- The manifest must resolve under `tools/devrunner/requests/`.
- At most 32 operations per manifest.
- Each entry may contain only `action`.
- Action names are allowlisted case-insensitively; duplicate actions are
  rejected.
- Category C and unimplemented actions are rejected before execution.
- Configured Python must be inside the app directory and named `python.exe`.
- App root must be inside the project root.
- The manifest parser uses `ConvertFrom-Json`; it never evaluates manifest text.

Path checks are lexical (`GetFullPath` plus prefix comparison), not
handle-based real-path checks. A pre-existing junction or symlink inside the
workspace could redirect a path. This is a known limitation for a
single-user developer workspace.

## Logging and secrets

Reports contain operation metadata, capped stdout/stderr, and command argument
arrays. The runner redacts common credential forms: `Authorization: Bearer` or
`Basic`, `--password`/`--token`/`--secret` values, `password=...`, `token=...`,
`api_key=...`, and URL user-info. Redaction is pattern-based and cannot
guarantee every secret format. Never put credentials in a manifest, a command
line, or an environment variable passed through the runner.

Reports are capped at `config.limits.maxReportBytes`. Logs are append-only
daily JSONL summaries. Both directories are ignored by Git; `.gitkeep` keeps
the directories present.

## Prohibited actions

The runner must not:

- disable or weaken Windows Defender, UAC, SmartScreen, or firewall policy;
- change DACLs, integrity labels, ownership, or service configuration for the
  Docker named pipe or Docker Desktop;
- expose the Docker API on TCP;
- run the runner or Docker as Administrator by default;
- grant the agent unrestricted filesystem, network, or process access;
- stop, remove, restart, or modify `Hi.Events`, `Redis`, or `PostgreSQL`;
- implement a persistent service, scheduled task, or auto-start entry;
- add a generic shell, PowerShell, `docker run`, or arbitrary command action.

Category C names exist to produce an explicit rejection, not to provide a
hidden implementation.

## Residual risks

1. A malicious local user who can edit `DevRunner.psm1`, `config.json`,
   `operations.json`, or the venv `pyvenv.cfg` can change behavior. File-system
   ACLs around the project are the real boundary.
2. The runner does not use a Windows Job Object; killing a timed-out direct
   child may not immediately kill every grandchild. Inspect Docker for orphaned
   runner-owned containers after a timeout.
3. Docker bridge networking is not an egress firewall. A browser process inside
   the container could reach network destinations allowed by Docker.
4. The pinned digest is for `linux/amd64`; a different architecture must be
   verified separately.
5. Pattern-based redaction can miss unusual credential formats.
6. Offline tests use mocks. They do not prove live Docker, Medium-integrity, or
   Obscura behavior. Live evidence must be recorded separately.
7. Lexical path containment does not resolve junctions or symbolic links.
8. `BrowserSmoke` still executes project code (`tests/manual_browser_smoke.py`
   and `browser_inspector.py`) at Medium. The base interpreter is outside the
   Low-labeled project, but a malicious edit to those scripts is not blocked by
   the interpreter choice. Review the project revision before approval.

## Verification checklist

Before claiming a secure runner run:

- [ ] Runner was started from ordinary Medium-integrity PowerShell, not an
      elevated prompt and not by the Low-integrity agent.
- [ ] `Status` reports the expected user and integrity level.
- [ ] `DockerCheck` reports the Docker server and context without errors.
- [ ] `Test-DevRunner.ps1` reports all tests passing under Windows PowerShell 5.1.
- [ ] No Defender, UAC, pipe ACL, firewall, service, or scheduled task was changed.
- [ ] Protected containers were checked individually and the results recorded.
      Do not infer an unobserved container is healthy; the accepted Phase 2
      filtered output showed only `Redis`.
- [ ] Obscura image digest/architecture matches the pinned values before smoke.
- [ ] After smoke, no `phishguard-obscura-*` container remains.
- [ ] Reports and logs contain no credentials.

If any check fails, stop and report the failure; do not weaken security to
make the check pass.