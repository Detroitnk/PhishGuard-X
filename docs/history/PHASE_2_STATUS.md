# Phase 2 Status

**Verdict: COMPLETE — all seven live browser cases passed.**
The optional browser adapter, its contract tests, the app failure and success
paths, the controlled fixtures, the documentation, and the separate
Medium-integrity development runner are implemented and accepted. The final
live run used the pinned `h4ckf0r0day/obscura` image, selected the unlabeled
base Python 3.12 interpreter, passed all seven `BrowserSmoke` scenarios, and
exited 0. The full 34-test Python suite and all 17 runner tests also passed.

Date: 2026-11-25.

## Acceptance result

| Area | Status | Evidence |
| --- | --- | --- |
| Docker client and server | **Pass** | `DockerCheck` `20261125-022311-386-DockerCheck.json`; Medium integrity; exit 0 |
| Pinned Obscura image | **Pass** | `ObscuraInspect` `20261125-022312-674-ObscuraInspect.json`; amd64/linux; exit 0 |
| Live browser smoke | **7/7 pass** | `BrowserSmoke` `20261125-024910-541-BrowserSmoke.json`; exit 0; `Smoke test finished with 0 failure(s).` |
| Timeout behavior | **Pass** | Live `PASS timeout case`; inner navigation deadline mapped to `InspectionTimeoutError` |
| Container cleanup | **Pass** | No leftover `phishguard-obscura-*` container reported after the acceptance run |
| Python regression suite | **34/34 pass** | `Test` `20261125-024945-783-Test.json`; `Ran 34 tests ... OK`; exit 0 |
| Development runner suite | **17/17 pass** | `Tests: 17  Passed: 17  Failed: 0` |
| Optional adapter and app UI | **Pass (tests)** | `browser_inspector.py`; off-by-default checkbox in `app.py`; worker failure keeps the ML result |
| Adapter contract tests | **Pass** | 13 tests with a fake runner |
| App tests | **Pass** | 7 Streamlit AppTest cases, including worker failure and a separate successful-observation panel |
| Dataset tests | **Pass** | 8 tests |
| Manual smoke-harness tests | **Pass** | 6 cleanup and integrity-preflight tests |
| Screenshots, redirect-chain capture, network/console logs | **Not implemented** | Outside this version |

## Pinned image

The locally inspected image is:

```text
h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
```

`ObscuraInspect` reports `amd64 / linux`, image user `65532`, and the digest
above. The local Docker metadata also carries the `0.2.7` and `latest` tags.
Digest verification confirms the local image content; it is **not** a
cryptographic signature check.

## Live browser evidence

The final Medium-integrity report records:

```text
BrowserSmoke   20261125-024910-541-BrowserSmoke.json
Result         Success
Exit code      0
Duration       19,840 ms
Python         Medium
Interpreter    C:\Users\gurja\AppData\Local\Programs\Python\Python312\python.exe
Docker         C:\Users\gurja\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe
```

All seven scenarios passed:

```text
PASS normal page
PASS login form
PASS suspicious page
PASS meta refresh redirect
PASS missing page
PASS timeout case
PASS unavailable-worker case
Smoke test finished with 0 failure(s).
```

The page cases verified the one-shot `fetch --eval` contract, non-root
container start, read-only/tmpfs setup, fixture reachability through
`host.docker.internal`, DOM parsing, form and password-field observations,
meta-refresh detection, and missing-page handling. The timeout and
unavailable-worker cases verified the two failure paths.

`Test` `20261125-024945-783-Test.json` records exit 0 and:

```text
Ran 34 tests in 9.641s

OK
```

## Timeout behavior

The slow fixture deliberately sleeps 8 seconds. For the smoke timeout
inspector, `DockerObscuraInspector(timeout=6)`, the inner navigation limit is
`max(5, 6 - 10) = 5` seconds.

| Deadline | Value | Role |
| --- | ---: | --- |
| Obscura navigation deadline | 5 seconds | Stops the slow page first |
| Adapter subprocess timeout | 6 seconds | Kills a hung Docker client |
| Overall runner smoke timeout | 600 seconds | Bounds the seven-case harness |

The earlier failure was a classification bug, not a timing bug. Obscura
returned `Network error: navigation exceeded 5000ms deadline` with a non-zero
exit; the adapter had translated only `subprocess.TimeoutExpired` into
`InspectionTimeoutError`. The adapter now recognizes that exact marker, calls
`docker rm -f` on the named container, and raises `InspectionTimeoutError`.
The normal `--rm` cleanup remains. The slow fixture and both timeout values
are unchanged.

## Windows Low-integrity issue and validated workaround

The first live attempt failed before Docker because the project tree inherited
a Windows Low mandatory integrity label. The label propagated to the venv
launcher and its Python child:

```text
icacls phishguard-ai-main\.venv\Scripts\python.exe
  ... Mandatory Label\Low Mandatory Level:(I)(NW)
icacls phishguard-ai-main\.venv
  ... Mandatory Label\Low Mandatory Level:(I)(OI)(CI)(NW)
icacls phishguard-ai-main
  ... Mandatory Label\Low Mandatory Level:(I)(OI)(CI)(NW)
```

Windows applies `TOKEN_MANDATORY_NEW_PROCESS_MIN`, so the venv Python and its
Docker CLI grandchild ran Low even when the runner itself was Medium. Docker
Desktop's named pipe denied the connection. Raising labels requires
`SeRelabelPrivilege`, which an ordinary Medium token does not have; relabeling
the tree, running elevated, or weakening the Docker pipe was rejected.

The validated workaround is the **unlabeled base Python 3.12** for the
stdlib-only smoke harness. `Get-DevRunnerSmokePython` reads the venv's
`pyvenv.cfg` and selects its base `python.exe`. The Medium runner then launches
a Medium child that can open the Docker pipe. The final report confirms both
`Python integrity: Medium` and the base Python path. The venv remains in use
for the app, tests, ML, pip, and training. The inherited project-tree label
itself is unchanged.

A direct venv invocation remains a diagnostic negative test: it prints
`Python integrity: Low` and exits 2 before creating a fixture or calling
Docker. That is the integrity boundary working as intended, not a Docker or
image fault.

## Security measures and residual limits

Implemented controls:

- non-root uid 65532, `--cap-drop=ALL`, and `no-new-privileges`;
- read-only root filesystem with a bounded tmpfs at `/tmp`;
- pid, memory, CPU, and wall-clock limits;
- `--rm` plus `docker rm -f` on both timeout paths;
- no host mount, Docker socket, privileged mode, or CDP token;
- host and `container:` network modes rejected;
- URL scheme allowlist, credential rejection, and a literal private/loopback
  guard that must be explicitly enabled for the local fixtures;
- bounded output and JSON shape validation;
- browser failures cannot abort the ML scan.

These are process-boundary controls, not a complete security guarantee.
Residual limits remain:

- A container shares the host kernel and is not a virtual machine.
- The default Docker bridge permits outbound traffic. The adapter does not
  create an egress firewall or proxy; production needs a network policy.
- A page can execute JavaScript and make network requests even though the
  adapter never clicks, types, submits forms, or downloads files.
- The private-host guard rejects literal addresses but does not resolve every
  hostname. `PHISHGUARD_OBSCURA_ALLOW_PRIVATE=1` intentionally relaxes the
  local fixture guard and must not be left on.
- The image digest was checked locally, not against a signing policy.
- No screenshots, visual similarity, redirect-chain capture, HAR/network logs,
  console capture, or combined risk verdict are implemented.
- The ML result remains a statistical risk assessment, not a guarantee.

The runner's protection policy names `Hi.Events`, `Redis`, and `PostgreSQL`.
The final filtered Docker output showed only `Redis`; the individual status of
`Hi.Events` and `PostgreSQL` was not verified in that output. This status does
not claim all three were healthy. No `phishguard-obscura-*` container remained.

## Reproduction

Run from ordinary Medium-integrity PowerShell, not as administrator:

```powershell
cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\tests\Test-DevRunner.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraInspect
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Test
```

Expected results are 17/17 runner tests, `Success (exit 0)` for Docker and
image inspection, all seven browser `PASS` lines, and 34/34 Python tests.

## Related documents

- `OBSCURA_INSTALLATION.md` — installation and pinned-image details.
- `OBSCURA_ARCHITECTURE.md` — adapter contract and security boundary.
- `INSTALLATION.md` — environment and test commands.
- `tools/devrunner/README.md` and `DEV_RUNNER_*.md` — runner operation and policy.

Phase 2 is complete; Phase 1 remains complete. Upstream attribution is
preserved in the repository READMEs and project context.
