# Obscura Installation

**Status: VERIFIED (Non-Administrator Windows 11, Medium Integrity, Docker Desktop + Pinned Obscura Image).**
The isolated Obscura one-shot adapter (`browser_inspector.py` + `evidence.py` + `assessment.py`) has been verified in ordinary non-Administrator Windows PowerShell 5.1 under **Medium integrity** using Python 3.12 (`PYTHONNOUSERSITE=1`) and Docker Desktop with the pinned `h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a` image.

Last verified on real Windows Docker host: **2026-12-01**.

## Verified Evidence Summary (2026-12-01)

All real checks below ran from standard non-Administrator Windows PowerShell 5.1 (never elevated as Administrator):

### 1. Controlled Fixture Verification (`BrowserSmoke`)
- Reports:
  - [20261201-082350-946-BrowserSmoke.json](../tools/devrunner/reports/20261201-082350-946-BrowserSmoke.json)
  - [20261201-082720-742-BrowserSmoke.json](../tools/devrunner/reports/20261201-082720-742-BrowserSmoke.json)
- Runtime profile: Medium-integrity process, Python 3.12, Docker available, pinned Obscura digest, controlled local fixture HTTP server via `host.docker.internal`.
- Outcome: **7/7 controlled cases passed** (`normal page`, `login form`, `suspicious page`, `meta refresh redirect`, `missing page`, `timeout case`, `unavailable-worker case`), **0 failures**, **exit code 0** in both runs.

### 2. Live Public Website Verification (`https://www.instagram.com/`)
- ML phishing probability: **4.7%** | Overall scan status: **`COMPLETED`** | Assessment confidence: **`LOW`**.
- Obscura successfully inspected the live DOM (`18` links, `97` scripts, `1` form, `0` iframes).
- Expected coverage disclosures shown honestly: no intermediate HTTP redirect hops traced, no network HAR/request/response capture, no TLS certificate collection, no browser console capture, no visual screenshot analysis, no form submission, and no temporal/repeated observation.

### 3. Unreachable Target Verification (`https://secure-login.account-verify.example/auth/session`)
- RFC 2606 `.example` test host: ML phishing probability **90.0%**; Obscura launched cleanly, target DNS resolution failed (`reason_code: "dns_resolution_failed"`), browser status **`failed`**, overall scan status **`PARTIAL`**, and no browser evidence was fabricated.

> **Sandbox Note:** Automated agent shells that inherit a Windows **Low Mandatory Level** token remain blocked from opening Docker Desktop's named pipe by design (`Blocked: Low Integrity`). Always use [start_api.ps1](../phishguard-ai-main/start_api.ps1), [start_phishguard.ps1](../phishguard-ai-main/start_phishguard.ps1), or `PhishGuard-X-DevRunner.ps1` from an ordinary **Medium-integrity** PowerShell prompt for live Docker execution.

## What is present

| Item | State |
| --- | --- |
| `obscura-main/` | Upstream source checkout, version 0.1.0, Apache-2.0; not built |
| Obscura executable | None on `PATH`; invokes pinned Docker container via `docker run --rm` |
| Docker client & daemon | Verified from Medium-integrity PowerShell (unreachable only from Low-integrity agent shells) |
| `h4ckf0r0day/obscura` image | Pulled, digest-verified, and passing both controlled `BrowserSmoke` (`7/7`) and live public DOM scans |
| Python Playwright | Used only for frontend headless Chromium E2E test harnesses, never for untrusted target scraping |

The Docker CLI reports the client version, but every daemon operation
fails with:

```text
permission denied while trying to connect to the docker API at
npipe:////./pipe/dockerDesktopLinuxEngine
```

`docker context show` returns `desktop-linux`. `docker version` has no
server section, `docker info` fails, and `docker image inspect
h4ckf0r0day/obscura` fails from the agent. This agent process therefore cannot
verify the image; the Medium runner did. This is a Low-integrity boundary; it
does not prove the interactive user is denied. See `PHASE_2_STATUS.md` and
`tools/devrunner/README.md` for the runner evidence.

## Standard non-Administrator execution (Streamlit + Obscura)

Running PhishGuard X with Obscura container inspection on Windows does **not** require Windows Administrator privileges:

- **Windows requirements:**
  1. Your standard user account belongs to the local `docker-users` group (Docker Desktop configures this on install).
  2. Docker Desktop is running under your account (`engine running`, `desktop-linux` context).
  3. Launch from an ordinary **Medium-integrity** PowerShell window (never inside a Low-integrity agent sandbox, and never elevated as Administrator).
- **Important Windows workspace-label nuance:** If the project folder carries a `Mandatory Label\Low Mandatory Level` ACE (for example, `PhishGuard-X` inside a sandboxed IDE tree), Windows automatically downgrades `phishguard-ai-main\.venv\Scripts\python.exe` to **Low integrity** even when invoked from a Medium-integrity prompt (`TOKEN_MANDATORY_NEW_PROCESS_MIN`). At Low integrity, Docker Desktop refuses `npipe:////./pipe/dockerDesktopLinuxEngine` with `permission denied`, and `_ctypes` DLL loads fail.
- **Supported standard-user fix (no Admin, no pipe ACL changes):**
  ```powershell
  cd C:\Users\gurja\Desktop\Machine\PhishGuard-X\phishguard-ai-main
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\start_phishguard.ps1
  ```
  Or via the development runner from ordinary Medium-integrity PowerShell:
  ```powershell
  cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action Streamlit -Approve
  ```
  Both select an unlabeled Medium-integrity Python 3.12 interpreter (from `.venv\pyvenv.cfg`) with `.venv\Lib\site-packages` pinned via `PYTHONPATH` and `PYTHONNOUSERSITE=1` whenever `.venv\Scripts\python.exe` carries a Low label.

## Preferred path: development runner

Use the runner from ordinary Medium-integrity PowerShell. It verifies the
pinned digest before any browser work and refuses to run the smoke test if the
image does not match.

```powershell
cd C:\Users\gurja\Desktop\Machine\PhishGuard-X
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action DockerCheck
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraInspect
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action ObscuraPull -Approve
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve
```

`ObscuraPull` and `BrowserSmoke` are category B. The runner protects existing
`Hi.Events`, `Redis`, and `PostgreSQL` containers and does not use a persistent
CDP server. Protection policy is not a health check: the final filtered Docker
output for this acceptance showed only `Redis`; the individual status of
`Hi.Events` and `PostgreSQL` was not verified in that output. See
`DEV_RUNNER_OPERATIONS.md`.

## Registry metadata (not a local install)

Docker Hub metadata was read from the public registry API:
https://hub.docker.com/v2/repositories/h4ckf0r0day/obscura/tags

| Field | Observed value |
| --- | --- |
| Repository | `h4ckf0r0day/obscura` |
| Tags checked | `latest` and `0.2.7` |
| OCI index digest | `sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a` |
| Platforms | `linux/amd64` and `linux/arm64` |
| amd64 image digest | `sha256:b3900c1c37d26cc561ca84637721e57230229f43ec3e5ad298a5073a3d1b07a7` |
| arm64 image digest | `sha256:4ace06bea4ddf41b6824cf394b46a2b18fc9a8bb57b352955cb7a2e23dc26f03` |
| Last pushed | 2026-11-14T20:25:21Z |

This confirms that the documented image and tags exist. It does **not**
prove that a local pull succeeds, that the image is safe, or that its
signature was verified. Pin the digest in a deployment and verify it through
the registry policy your organization uses.

## Upstream persistent serve route (reference only; not used)

Obscura documents a Docker image that runs `obscura serve` by default. The
upstream documentation describes the image as distroless and non-root (uid
65532), with CDP on port 9222 and an authentication token supplied through
`OBSCURA_CDP_TOKEN`. This project does **not** use the persistent server route
for the app or the runner; it is retained only as upstream reference. The
supported route is the one-shot `fetch` adapter below.

### 1. Generate a token

From the repository root:

```powershell
$env:OBSCURA_CDP_TOKEN = .\phishguard-ai-main\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Do not commit the token or paste it into logs.

### 2. Pull the pinned image

```powershell
docker pull h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
```

The tag form `h4ckf0r0day/obscura` is what the upstream quick start uses.
The digest form above is preferred for reproducibility. Confirm the digest
after pulling:

```powershell
docker image inspect h4ckf0r0day/obscura --format "{{.Id}} {{.RepoDigests}}"
```

### 3. Start the server on loopback

```powershell
docker run -d --name obscura `
  -p 127.0.0.1:9222:9222 `
  -e OBSCURA_CDP_TOKEN `
  h4ckf0r0day/obscura
```

This is the upstream quick-start shape. It publishes CDP only to the host
loopback interface and passes the token from the environment. Do not change
the bind address to `0.0.0.0`.

Check the container and endpoint:

```powershell
docker ps --filter name=obscura
docker logs obscura
curl.exe -H "Authorization: Bearer $env:OBSCURA_CDP_TOKEN" http://127.0.0.1:9222/json/version
```

CDP clients must send `Authorization: Bearer <token>`. The exact response
depends on the running version; treat it as an operational check, not a
security proof.

### 4. Stop and remove

```powershell
docker stop obscura
docker rm obscura
```

### Persistent storage (only if needed)

The production example in the upstream documentation runs `serve` with a
storage directory. The image runs as uid 65532, so the storage directory
must be writable by that uid. Do not run the container as root to work
around a permission error. A named volume must be checked before use:

```powershell
docker run -d --name obscura --restart unless-stopped `
  -p 127.0.0.1:9222:9222 `
  -e OBSCURA_CDP_TOKEN `
  -v obscura-data:/data `
  h4ckf0r0day/obscura serve --host 0.0.0.0 --storage-dir /data
```

This project has not verified volume ownership or the `serve` arguments
here. If persistence is unnecessary, use the one-shot inspection route
below instead; it has no storage mount.

## Implemented one-shot inspection route

The app uses `obscura fetch` in a disposable container, not the persistent
CDP server. This avoids publishing a port, storing cookies, or reusing a
browser session. It requires only the image, not a running Obscura service.
The runner is the preferred interface; the raw form below documents the
adapter's equivalent controls:

```powershell
docker run --rm --read-only `
  --user 65532:65532 `
  --cap-drop=ALL --security-opt=no-new-privileges `
  --pids-limit=128 --memory=4g --cpus=2 `
  --tmpfs /tmp:rw,noexec,nosuid,size=64m `
  h4ckf0r0day/obscura fetch https://example.com `
  --timeout 20 --eval "(function(){return document.title;})()"
```

The Python adapter at `phishguard-ai-main/browser_inspector.py` adds the
timeout, URL validation, JSON parsing, and `docker rm -f` cleanup. It does
not pass `OBSCURA_CDP_TOKEN` because `fetch` does not use the CDP server.

`--read-only` and the tmpfs are defense-in-depth choices, not upstream
requirements. They were exercised in the seven-case acceptance run: the image
started non-root with the read-only root filesystem and tmpfs and rendered the
five page cases. If a future image writes outside `/tmp`, treat that as a
runtime finding and fix the storage path rather than silently running the
container privileged.

## Controlled test route

After the Medium-integrity runner and image are available, prefer:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tools\devrunner\PhishGuard-X-DevRunner.ps1 -Action BrowserSmoke -Approve
```

The runner is the supported path because it selects the
unlabeled base Python 3.12 and passes the absolute Docker executable. A direct
venv invocation prints
`Python integrity: Low` and exits 2 before opening a fixture; that is the
confirmed project-tree label, not a Docker fault.

The script starts a temporary `127.0.0.1` fixture server and addresses it
through `host.docker.internal`. It covers a normal page, login form,
suspicious design, meta-refresh redirect, missing page, slow page, and a
missing Docker binary. It does not visit live sites. The slow endpoint sleeps
8 seconds; the inspector's inner Obscura navigation deadline is 5 seconds and
produced `PASS timeout case`. A deadline result is mapped to
`InspectionTimeoutError` and force-removes the named container.

The historical Phase 2 baseline run (`20261125-024910-541-BrowserSmoke.json`, `19,840 ms`, `7/7`) has since been superseded by verified current full-stack runs from standard Medium-integrity Windows PowerShell 5.1:

```text
BrowserSmoke   20261201-082350-946-BrowserSmoke.json  (Exit code 0, Cases 7/7 passed, 17,459 ms)
BrowserSmoke   20261201-082720-742-BrowserSmoke.json  (Exit code 0, Cases 7/7 passed, 16,556 ms)
```

Notice `history/PHASE_3_STATUS.md` remains preserved as the archival record of when Phase 3 initially logged Low-integrity blocking before the Medium-integrity DevRunner and `start_api.ps1` / `start_phishguard.ps1` base-Python workflow resolved standard-user execution.

The app needs one environment variable for this local route:

```powershell
$env:PHISHGUARD_OBSCURA_TIMEOUT = "45"
```

The `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` environment variable is no longer read
by the production Streamlit app. Private-network access is restricted to
explicitly authorized local test fixtures in `manual_browser_smoke.py`, which
passes `allow_private_network=True` directly to the inspector constructor.

If `host.docker.internal` cannot reach the host, put the fixtures in a
container on the same isolated Docker network. Do not solve it by disabling
the container boundary or adding host networking for untrusted pages.

## Windows alternatives (documented, not used)

- **Windows release `.zip`:** no compiler, but the browser runs directly on
  the host. It is not an isolation boundary. Use it only for controlled
  pages and only with approval.
- **Source build:** requires Rust, a C/C++ toolchain, and roughly 5 GB for
  the first V8 build. The documented binary build is:

  ```powershell
  cargo build --release -p obscura-cli --bins --features render
  ```

  The render feature is required for screenshots. The stealth variant adds
  CMake/BoringSSL. Follow the upstream `AGENTS.md`: use `cargo nextest`, not
  `cargo test`. No build was attempted here.

## Acceptance checklist (completed)

1. Opened ordinary Medium-integrity PowerShell; did not run as administrator.
2. `DockerCheck` succeeded with exit 0.
3. `ObscuraInspect` succeeded and verified the pinned digest.
4. `BrowserSmoke -Approve` passed all seven outcomes. The harness printed
   `Python integrity: Medium` and `Python executable:` pointing at the base
   3.12 path before the fixtures. The runner selects that unlabeled base
   interpreter for this stdlib-only harness because the project tree inherits
   a Low label; the venv is still used for the app, tests, ML, pip, and
   training. No labels or Docker permissions were changed.
5. `Test` passed all 34 Python tests with exit 0.
6. The runner suite passed 17/17.
7. No `phishguard-obscura-*` container remained after the run. The runner
   protection policy names `Hi.Events`, `Redis`, and `PostgreSQL`; the final
   filtered Docker output showed only `Redis`, so no claim is made here that
   all three were individually healthy.

The underlying Low label on the project tree remains. The base-Python
selection is a validated workaround for this stdlib-only smoke harness, not a
security change.


## Security constraints

- Bind CDP to `127.0.0.1`; require the token; never expose port 9222.
- Use the non-root image user (uid 65532); do not add `--privileged`, host
  networking, host mounts, or the Docker socket.
- Treat the container as a process boundary, not a VM.
- Restrict egress for untrusted pages. The default Docker bridge is not an
  egress firewall; production needs a network policy.
- Do not submit forms, enter credentials, upload files, or download files.
- Discard the worker after each inspection and enforce a wall-clock timeout.
- Never test live malicious sites.

## Network Isolation and Egress Restrictions (Stage C / DOCKER-01)

By default, Docker containers run on the standard Docker bridge network, which allows
outbound Internet access and inter-container communication unless restricted.
For high-security or production browser isolation deployments:

1. **Create an isolated internal Docker network (no outbound internet or host access):**
   ```bash
   docker network create --internal phishguard-isolated
   ```
2. **Or configure a dedicated egress-restricted network with inter-container communication disabled:**
   ```bash
   docker network create --opt "com.docker.network.bridge.enable_icc=false" phishguard-restricted
   ```
3. **Configure PhishGuard X to use the isolated network:**
   - Set the environment variable:
     ```powershell
     $env:PHISHGUARD_OBSCURA_NETWORK = "phishguard-isolated"
     ```
   - Or instantiate `DockerObscuraInspector(network="phishguard-isolated")`.

The inspector strictly enforces network name validation (`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
and refuses insecure modes (`host` and `container:*`).

## Image Digest Enforcement (Stage C / DOCKER-02)

To prevent supply-chain poisoning via mutable image tags (such as `:latest`), the default
Obscura image configuration is permanently pinned to an immutable SHA-256 digest:

```text
h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
```

To enforce strict digest pinning in production environments, set:
```powershell
$env:PHISHGUARD_REQUIRE_PINNED_IMAGE = "1"
```
When enabled, any custom image without an immutable `@sha256:` digest is rejected.

## Attribution

Obscura is by h4ckf0r0day, Apache-2.0:
https://github.com/h4ckf0r0day/obscura

The authoritative installation and production details are in the upstream
documentation under `obscura-main/docs/`.