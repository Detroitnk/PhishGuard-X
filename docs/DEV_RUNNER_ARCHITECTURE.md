# Development Runner Architecture

## Purpose

`tools/devrunner/` is a local, manually launched PowerShell 5.1 runner for
PhishGuard X development operations. It exists because the DeepAI Code agent
process runs at Windows Low integrity while Docker Desktop's engine pipe is
usable only from a Medium-or-higher integrity process. The runner is the
human-controlled boundary between agent-prepared requests and privileged local
tools.

It is not a service, daemon, remote endpoint, privilege-escalation helper, or
general command executor.

## Component map

| Component | Responsibility |
| --- | --- |
| `PhishGuard-X-DevRunner.ps1` | CLI parameter binding, module import, exit code. |
| `modules/DevRunner.psm1` | Policy, allowlist validation, approvals, process execution, actions, reports. |
| `config.json` | Local paths, timeouts, output limits, ports, protected containers, pinned Obscura metadata. |
| `operations.json` | Metadata mirror for every operation; validated against hardcoded policy. |
| `requests/` | JSON task manifests containing action names only. |
| `reports/` | One JSON report per operation. |
| `logs/` | Append-only daily JSONL audit entries. |
| `tests/Test-DevRunner.ps1` | Offline acceptance tests using mocks. |

## Trust boundaries

1. **Agent boundary.** The agent may write project files and manifests, but it
   must not launch the runner at Medium integrity. The human starts the runner.
2. **Runner boundary.** The runner owns operation selection, approval, fixed
   executable paths, argument arrays, timeouts, output caps, and logging.
3. **Windows boundary.** Windows integrity control and UAC remain unchanged.
   The runner does not request elevation and does not alter Docker pipe ACLs.
4. **Docker boundary.** The Docker CLI is used from the runner at Medium or
   higher integrity. Existing containers are read-only to the runner.
5. **Obscura boundary.** Browser work is delegated to the existing one-shot
   Python adapter and a disposable constrained container.

## Execution flow

```text
CLI or manifest
  -> load config.json (project-root containment checks)
  -> load operations.json and compare every category/flag with hardcoded policy
  -> resolve action name (case-insensitive allowlist)
  -> detect Windows identity and integrity level
  -> reject category C or unimplemented operations
  -> block Docker operations below Medium integrity
  -> print the planned commands
  -> category B: require -Approve or interactive "yes"
  -> execute action through fixed ProcessStartInfo argument arrays
  -> cap/redact output, preserve exit code and timeout
  -> write JSON report and JSONL audit entry
  -> return the operation exit code
```

## Policy is authoritative in code

`$script:Policy` in `DevRunner.psm1` is the source of truth. At startup the
module loads `operations.json` and verifies, for every operation:

- the category (`A`, `B`, or `C`) matches;
- the `implemented` flag matches;
- the Docker, Git, and container-support flags match;
- a non-empty description exists;
- there are no unknown or missing operation names.

If the mirror differs, the runner fails closed before executing anything. The
JSON file cannot add an operation or weaken a category.

## Process execution

`Invoke-DevRunnerProcess` uses `System.Diagnostics.ProcessStartInfo`:

- fixed executable path;
- argument array converted to a Windows command line with a local quoting
  helper (no `Invoke-Expression`, no `cmd /c`, no shell string);
- working directory checked by the action builder;
- redirected UTF-8 stdout/stderr;
- timeout enforced with `WaitForExit(milliseconds)` and `Kill()`;
- exit code preserved (timeout is `124`);
- output limited by UTF-8 byte count and credential-redacted;
- no environment capture or credential passing.

The default executor passes `config.limits.maxOutputBytes`. Actions accumulate
command audit records (executable, argument array, working directory, exit code,
duration, timeout flag) in the report.

## Python environment

`config.pythonRelative` must resolve inside the app directory and the leaf must
be `python.exe`. The runner never falls back to `py`, `python`, or system Python.
Python actions run with the app directory as the working directory:

| Action | Fixed command |
| --- | --- |
| `Test` | `python -m unittest discover -s tests -v` |
| `ValidateDataset` | `python -m unittest discover -s tests -p test_dataset.py -v` |
| `PipCheck` | `python -m pip check` |
| `InstallRequirements` | `python -m pip install -r requirements.txt` |
| `Train` | `python train.py` |
| `Streamlit` | `python -m streamlit run app.py --server.headless true --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false` |
| `BrowserSmoke` | base Python 3.12 `tests/manual_browser_smoke.py` |

## Docker integration

Read-only actions call only:

```text
docker version
docker info
docker context show
docker ps -a --format ...
docker image ls --format ...
docker image inspect h4ckf0r0day/obscura:latest --format {{json .}}
docker logs --tail 200 --timestamps <runner-owned-container>
```

`DockerCheck` parses `docker version` for a `Server:` section and requires
`docker info` to succeed. If the server is unreachable, the result is `Blocked`
with exit `2`, not a crash or a false success.

`ObscuraPull` is the only image-changing operation:

1. `docker pull h4ckf0r0day/obscura@sha256:e70...`
2. `docker tag <digest> h4ckf0r0day/obscura:0.2.7`
3. `docker tag <digest> h4ckf0r0day/obscura:latest`
4. inspect and verify architecture, OS, and `RepoDigests`.

There is no generic `docker run`, stop, remove, kill, privileged mode, host
network mode, host mount, Docker socket mount, or Compose mutation operation.

## Obscura smoke flow

`BrowserSmoke` first performs `ObscuraInspect`. It refuses to continue unless
the pinned image verifies. It then runs the existing seven-case harness with
the unlabeled base Python 3.12 selected from the venv `pyvenv.cfg`, passing
the validated absolute Docker path in `PHISHGUARD_OBSCURA_DOCKER`; it does not
prepend a directory to `PATH`. The project tree inherits a Low label, so the
venv launcher cannot preserve the runner's Medium child token. The harness
talks to the container through the adapter; the runner does not add a second
container implementation. Local fixtures are served on `127.0.0.1` and reached
from the container through `host.docker.internal`.

## Manifests

A manifest is validated before any operation runs:

- resolves under `tools/devrunner/requests/`;
- maximum 32 entries;
- each entry has exactly one `action` property;
- action must exist and be implemented;
- category C is rejected;
- duplicates are rejected;
- no approval or command fields exist.

The manifest is a convenience for the human, not an authorization token.
Category B still needs `-Approve` or an interactive answer.

## Reports and logs

Report fields:

```text
schemaVersion, operation, timestampUtc, timestampLocal, user, integrityLevel,
workingDirectory, commandCategory, approvalStatus, requestSource, exitCode,
executionDurationMs, resultStatus, summary, stdout, stderr, commands[]
```

A JSONL entry records the operation, category, approval status, exit code,
result, duration, report path, and summary. Full output stays in the capped
report.

## Result and exit codes

| Code | Meaning |
| ---: | --- |
| `0` | Success. |
| `2` | Blocked: Docker integrity/server unavailable, missing image, dirty Git tree, blocked port. |
| `3` | Rejected: category C or unimplemented operation. |
| `4` | Invalid/rejected action, config, parameter, path, or container name. |
| `5` | Approval denied. |
| `124` | Child process timeout. |
| other | Native child exit code is preserved when it is the result. |

## Extension rules

To add an operation: add it to the hardcoded policy, the JSON mirror, and an
action branch with a fixed argument array; add a test. Never add a JSON command
field, a free-form argument parameter, or a generic shell/Docker escape hatch.
Category C entries must remain unimplemented.

## Known architectural limits

- Lexical path containment, not handle-based real-path containment.
- No Windows Job Object for grandchild termination.
- No concurrency lock across two runner processes; duplicate detection is
  within a manifest.
- Docker bridge networking is constrained but not an egress firewall.
- Offline acceptance does not prove live Docker/Obscura behavior.