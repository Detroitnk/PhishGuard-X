# PhishGuard X — Deployment Security & Hardening Specification

## 1. Executive Summary

This document defines the deployment security controls, isolation boundaries, configuration baselines, and residual risks for **PhishGuard X** as verified during **Phase 5D**.

PhishGuard X combines a machine-learning lexical classifier with an optional containerized headless browser inspection layer (Obscura). Because browser inspection involves executing JavaScript from untrusted target websites, deployment security is structured around defense-in-depth: strict container isolation, network isolation, cryptographic artifact integrity verification, loopback interface binding, and two-layer SSRF defenses.

---

## 2. Docker & Container Containment Architecture

Browser inspection executes through disposable, short-lived Docker containers running the Obscura engine. The container lifecycle is managed by [browser_inspector.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/browser_inspector.py).

### 2.1 Container Launch Hardening
Every container instance is launched with the following immutable flags:

| Flag | Value / Parameter | Security Purpose |
|:---|:---|:---|
| `--read-only` | Active | Renders container root filesystem completely read-only, preventing persistence or malware staging. |
| `--user` | `65532:65532` | Runs as an unprivileged, non-root user (distroless `nonroot`), preventing root escalation. |
| `--cap-drop` | `ALL` | Drops all Linux capabilities (including `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`). |
| `--security-opt` | `no-new-privileges` | Prevents child processes from gaining additional privileges via setuid binaries. |
| `--pids-limit` | `128` | Restricts maximum process count to mitigate fork bombs and runaway worker threads. |
| `--memory` | `4g` (default) | Enforces hard memory ceiling to prevent host system denial-of-service (OOM). |
| `--cpus` | `2` (default) | Restricts CPU resource consumption to prevent thread starvation on the host. |
| `--tmpfs` | `/tmp:rw,noexec,nosuid,size=64m` | Provides a bounded, temporary scratch space with `noexec` (execution blocked) and `nosuid`. |
| `--rm` | Active | Ensures the container is automatically removed immediately upon process termination. |

### 2.2 Host Isolation Guarantees
- **No Port Exposures:** Neither `-p`, `-P`, nor `--publish` is passed. The worker never exposes network listening ports to the host or external network.
- **No Volume Mounts:** Neither `-v` nor `--volume` is passed. No host filesystem directories or Docker sockets (`/var/run/docker.sock`) are mounted into the container.
- **Explicit Cleanup:** In addition to `--rm`, `DockerObscuraInspector._remove_container()` issues an explicit `docker rm -f` command upon timeout or abnormal termination.

### 2.3 Image Digest Pinning
- **Default Image Reference:**
  ```text
  h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
  ```
- **Strict Digest Pinning (`PHISHGUARD_REQUIRE_PINNED_IMAGE`):** When set to `1` / `true`, the adapter refuses any container image that lacks an explicit `@sha256:` digest pin.

### 2.4 Container Network Isolation
- **Network Mode Validation:** The adapter strictly rejects insecure network modes:
  - `host` networking is denied.
  - `container:*` network sharing is denied.
- **Dedicated Bridge Networks:** Users can supply an isolated user-defined Docker bridge network via `PHISHGUARD_OBSCURA_NETWORK` (e.g., `phishguard_isolated_net` with no host-route connectivity).

---

## 3. SSRF & DNS Rebinding Defenses

Target URL inspection enforces a multi-layer defense against Server-Side Request Forgery (SSRF) and DNS rebinding attacks.

```mermaid
flowchart TD
    URLInput["User URL Input"] --> PySanitize["Layer 1: Python Pre-Validation (browser_inspector._clean_url)"]
    
    subgraph Layer1["Layer 1 Checks"]
        PySanitize --> L1["Length Limit <= 2048 chars"]
        L1 --> L2["Scheme Whitelist (http/https only)"]
        L2 --> L3["Credential Rejection (no user:pass@)"]
        L3 --> L4["Hostname Rejection (localhost, *.localhost)"]
        L4 --> L5["IPv4 Canonicalization (octal, hex, dword -> dotted quad)"]
        L5 --> L6["Literal IP Deny-Set (RFC1918, 127/8, 169.254/16, ::1, fc00::/7)"]
        L6 --> L7["Best-Effort DNS Pre-Resolution (socket.getaddrinfo)"]
    end

    Layer1 -->|Pass| ContainerLaunch["Spawn Disposable Obscura Container"]
    Layer1 -->|Fail| RejectURL["Reject with InvalidTargetError"]

    subgraph Layer2["Layer 2: Obscura Connection Gate (Inside Container)"]
        ContainerLaunch --> NetConnect["Obscura Engine Socket Connection"]
        NetConnect --> RustResolver["obscura_ssrf::SsrfGuardResolver"]
        RustResolver --> ConnectTimeIPCheck{"Is Resolved IP in Forbidden Deny-Set?"}
        ConnectTimeIPCheck -->|Yes: Abort Connection| RebindBlocked["SSRF / Rebinding Blocked at Connection Time"]
        ConnectTimeIPCheck -->|No: Public Target| FetchDOM["Proceed to HTTP Fetch & Render"]
    end
```

### 3.1 Defense-in-Depth Layering
1. **Application Pre-Flight Filter (Python):**
   - Strips non-printable characters and whitespace.
   - Enforces a 2,048 character limit ([features.URL_LENGTH_LIMIT](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/features.py)).
   - Enforces `http` / `https` scheme restriction.
   - Normalizes non-canonical IPv4 representations via `canonicalize_ipv4` (octal `0177.0.0.1`, hex `0x7f000001`, dword integer `2130706433`).
   - Blocks forbidden literal IP addresses (loopback, RFC1918, link-local, cloud metadata `169.254.169.254`, IPv6 `::1`, and unique-local `fc00::/7`).
   - Performs pre-flight DNS resolution via `socket.getaddrinfo` to catch static domains resolving to private infrastructure prior to container launch.
2. **True Connection-Time Enforcement Gate (Obscura Rust Engine):**
   - DNS pre-resolution alone **does not** defend against DNS rebinding (where TTL=0 resolves to a public IP during pre-check, then switches to `127.0.0.1` or `169.254.169.254` inside the browser).
   - Obscura's `obscura_ssrf::SsrfGuardResolver` intercepts every resolved IP address immediately before socket connect. If any resolved socket address belongs to a forbidden range, connection establishment is aborted.
3. **Hardcoded Production Setting:**
   - In [app.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/app.py), `collect_browser_inspection(url, allow_private=False)` is hardcoded.
   - The environment variable `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` was completely excised from production paths and is restricted solely to offline test harness fixtures.

---

## 4. Web Application Security & Loopback Binding

Streamlit provides the interactive analytical user interface.

### 4.1 Interface Exposure Mitigation (UI-01)
- **Problem:** Streamlit by default binds to wildcard interfaces (`0.0.0.0:8501`), which exposes the unauthenticated dashboard to the entire local area network.
- **Hardened Configuration ([.streamlit/config.toml](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/.streamlit/config.toml)):**
  ```toml
  [server]
  address = "127.0.0.1"
  port = 8501
  headless = true

  [browser]
  gatherUsageStats = false
  ```
- **Guaranteed Loopback:** Because `.streamlit/config.toml` is read by the Streamlit server engine before socket creation, direct CLI invocations (`streamlit run app.py`) are strictly bound to `127.0.0.1:8501`.
- **Multi-User Deployments:** Production multi-user deployments must sit behind an authenticating reverse proxy (e.g., NGINX or Envoy) providing TLS termination, HTTP basic auth / OAuth2 proxy, and rate limiting.

---

## 5. Development Runner Security (DevRunner)

The developer automation tool [tools/devrunner](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/tools/devrunner) operates under strict privilege and authorization gates:

### 5.1 Operation Classification & Permission Model
- **Category A (Read-Only):** `Status`, `Diagnostics`, `Test`, `DockerCheck`, `DockerLogs`, `GitStatus`, `Report`. Allowed non-interactively without approval.
- **Category B (State-Modifying):** `Train`, `Streamlit`, `InstallRequirements`, `ObscuraPull`, `BrowserSmoke`, `GitFetch`, `GitPull`. Denied in non-interactive mode unless `-Approve` switch is explicitly provided.
- **Category C (Prohibited Operations):** `DockerPrivileged`, `DockerHostNetwork`, `DockerSocketMount`, `DeleteProject`, `GitResetHard`, `GitPushForce`, `SecurityModify`, `AdminShell`. Unconditionally rejected even if `-Approve` is specified.

### 5.2 Mandatory Integrity Control & Python Discovery
- On Windows systems with Low mandatory integrity labels, Python inside the project venv inherits the Low label and is blocked by the Windows kernel from opening the Docker named pipe.
- `Get-DevRunnerSmokePython` resolves an external Python interpreter outside the Low-labeled project tree to run the stdlib-only smoke harness without requiring administrative privileges or altering Docker ACLs.

---

## 6. Supply-Chain & Model Artifact Integrity

1. **Model Artifact Manifest Verification ([generate_manifest.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/generate_manifest.py)):**
   - Model weights (`model.joblib`) and metadata (`metadata.joblib`) are verified against [artifacts/manifest.json](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/artifacts/manifest.json) using SHA-256 digests.
   - [app.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/app.py) `load_artifacts()` calls `verify_artifact_integrity()` before invoking `joblib.load()`, thwarting pickle deserialization remote code execution (RCE).
2. **Dataset Download Verification ([download_dataset.py](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/download_dataset.py)):**
   - Automatically computes and verifies SHA-256 hash `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` before persisting dataset CSV files.
3. **Exact Dependency Pinning ([requirements.lock](file:///c:/Users/gurja/Desktop/Machine/PhishGuard-X/phishguard-ai-main/requirements.lock)):**
   - Pinned exact versions with `==` to prevent supply-chain drift and dependency confusion.

---

## 7. Residual Risks & Operational Limitations

1. **BROWSER-01 (In-Page JavaScript Realm):**
   - Status: **PARTIALLY MITIGATED**.
   - Defenses: Pristine prototype borrowing via hidden `<iframe>`, clobber-proof form action extraction, recursive DOM tree walk fallback, active prototype tamper detection, and risk escalation to `LEVEL_ELEVATED`.
   - Residual Limitation: True engine-level V8 isolated worlds (`Page.createIsolatedWorld`) require upstream Obscura runtime enhancements in `deno_core`.
2. **Docker Engine Access in Sandboxed Environments:**
   - In restricted environments (such as sandboxes or unprivileged containers), direct access to the host Docker daemon named pipe may be denied by OS security policy.
   - When Docker is unavailable, PhishGuard X cleanly falls back to ML-only screening with appropriate UI warnings.
