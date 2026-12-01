# Obscura Architecture

**Status: Verified end-to-end under Medium-integrity Windows PowerShell (2026-12-01).**
The one-shot Obscura adapter (`browser_inspector.py`), immutable evidence mapper (`evidence.py`), and deterministic assessment engine (`assessment.py`) have been verified via:
- **Controlled fixture runs (`BrowserSmoke`):** `20261201-082350-946-BrowserSmoke.json` and `20261201-082720-742-BrowserSmoke.json` — both **7/7 cases passed**, **0 failures**, **exit code 0** from non-Administrator PowerShell 5.1 at Medium integrity using Python 3.12 and Docker with the pinned image digest.
- **Live public website verification:** `https://www.instagram.com/` completed (`4.7%` ML probability, `COMPLETED`, live DOM: `18` links, `97` scripts, `1` form, `0` iframes, assessment confidence `LOW`) with uncollected channels disclosed transparently.
- **Unreachable target verification:** Reserved test domain `https://secure-login.account-verify.example/auth/session` completed ML screening (`90.0%`) and handled NXDOMAIN honestly as `dns_resolution_failed` (`browser: failed`, scan `PARTIAL`, zero fabricated telemetry).

This document separates the implemented one-shot adapter and evidence pipeline from capabilities that remain unimplemented.

## Goals and non-goals

Goals:

1. Keep URL machine learning usable when the browser worker is absent.
2. Make browser inspection opt-in and separate from the model prediction.
3. Use a disposable, non-root container with a bounded lifetime and no host
   credentials, mounts, or Docker socket.
4. Return structured observations, not an automatic verdict.

Not implemented in this version: screenshots, visual similarity, a
persistent CDP session, redirect-chain capture, HAR/network logs, console
capture, downloads, automatic clicking, form filling, or credential
submission. Browser observations never enter the ML feature matrix or change
the ML label or probability; a separate rule-based assessment combines the two
evidence streams without a combined numeric score.

## Current data flow

```text
Streamlit URL Scanner
  |
  +-- 19 lexical features -- RandomForestClassifier -- MLPrediction
  |     label, phishing probability (unchanged by browser evidence)
  |
  +-- optional checkbox
          |
          v
    DockerObscuraInspector.inspect(url)
          +-- validate scheme, host, credentials
          +-- docker run --rm ... pinned Obscura digest
          |     fetch URL --timeout N --eval <observation script>
          +-- parse one JSON object from stdout with strict types and caps
          +-- InspectionResult
          v
    collect_browser_evidence(...) -- EvidenceCollection
          +-- observations and source attribution
          +-- findings and stable reason codes
          +-- coverage, truncation, sanitized values
          v
    assess(MLPrediction, EvidenceCollection) -- CombinedAssessment
          +-- level, drivers, confidence, caveats, uncertainty
          +-- no combined numeric score and no "safe" level
```

The model result is rendered before the browser call. A browser failure
cannot replace or hide the ML result. The ML object is passed into the
assessment by value; no browser data is used to compute it.

## One-shot fetch instead of a persistent CDP server

Each inspection runs one `obscura fetch` process in a new container and
discards it with `--rm`. No CDP port is published, no profile is reused, and
no cross-request state can accumulate.

The tradeoff is that screenshots, rich redirect chains, network capture, and
Playwright/Puppeteer control are unavailable in this version. A persistent
`obscura serve` worker with a token-protected loopback port is documented
upstream, but it is not implemented or tested here. It would add session
isolation, token handling, port lifecycle, and a new client dependency.

## Module contract

Implementation: `phishguard-ai-main/browser_inspector.py`.

`DockerObscuraInspector.inspect(url)` returns an `InspectionResult` with:

| Field | Meaning |
| --- | --- |
| `requested_url` | Validated URL passed to the worker |
| `final_url` | `location.href` after navigation |
| `title` | `document.title` |
| `text_excerpt` | First 2,000 characters of rendered text |
| `form_count` | Number of forms |
| `password_field_count` | Number of password inputs |
| `form_actions` | Up to 10 action/method pairs |
| `link_count` | Number of links |
| `iframe_count` | Number of iframes |
| `iframes` | Up to 10 iframe `src`/title/sandbox metadata objects |
| `meta_refresh` | Whether a meta refresh exists |
| `meta_refresh_target` | Declared refresh target, sanitized by the evidence layer |
| `script_count` | Number of scripts |
| `title_truncated` | Worker had to truncate the page title |
| `text_truncated` | Worker had to truncate the text excerpt |
| `form_actions_truncated` | Worker had to truncate the action list |
| `iframes_truncated` | Worker had to truncate the iframe list |
| `elapsed_ms` | Wall-clock time for the worker call |
| `image` | Pinned image digest or operator override used |

Exceptions:

- `WorkerUnavailableError`: Docker is missing, denied, or cannot start.
- `InspectionTimeoutError`: the deadline expired; the named container is
  force-removed. This includes both the adapter's outer subprocess timeout and
  Obscura's inner navigation-deadline error (`navigation exceeded ... deadline`).
- `InvalidTargetError`: scheme, host, credentials, or private-target validation
  rejected the URL before a container starts.
- `BrowserInspectionError`: non-zero worker exit, malformed JSON, wrong field
  types, or an oversized payload.

The navigation deadline is deliberately shorter than the outer subprocess
timeout (10 seconds shorter, with a 5-second floor). A slow page normally
returns Obscura's deadline error before the adapter has to kill the Docker
client. The adapter classifies that specific error as
`InspectionTimeoutError`; it does not turn every worker failure into a timeout.

These exceptions are mapped by `evidence.py` to stable collection statuses and
shown as warnings; the ML result remains visible.

## Container construction

The command is an argument list, never a shell string. The core flags are:

```text
docker run --rm --name phishguard-obscura-<id>
  --read-only --user 65532:65532
  --cap-drop=ALL --security-opt=no-new-privileges
  --pids-limit=128 --memory=4g --cpus=2
  --tmpfs /tmp:rw,noexec,nosuid,size=64m
  [--network <configured network>]
  [--allow-private-network]
  h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a
  fetch <url> --timeout <seconds> --eval <script>
```

There is no volume, no Docker socket, no `--privileged`, and no
`OBSCURA_CDP_TOKEN` because the one-shot `fetch` path does not use the CDP
server. Host and `container:` network modes are rejected; a configured bridge
network is still not an egress firewall. The image user is pinned explicitly
even though upstream already describes uid 65532.

The JavaScript observation script is an IIFE with an ES5-compatible body. It
reads the DOM and returns one JSON-serializable object. It does not click,
type, submit, upload, or download.

## Evidence and combined assessment

Implementation: `phishguard-ai-main/evidence.py` and
`phishguard-ai-main/assessment.py`. Both are independent of Streamlit, model
loading, and Docker execution.

### Evidence collection

`collect_browser_evidence(url, inspector)` converts an `InspectionResult` or a
typed adapter exception into an immutable `EvidenceCollection` with schema
version `1.0`, UTC ISO-8601 timestamps, a stable collection status, a stable
reason code, and source attribution for every observation and finding.

| Status | Reason examples | Meaning |
| --- | --- | --- |
| `not_requested` | `not_requested` | No browser call was requested |
| `collected` | empty | Worker returned a valid result |
| `timeout` | `navigation_timeout` | Navigation deadline or subprocess deadline |
| `unavailable` | `worker_unavailable`, `container_startup_failed` | Docker missing, pipe denied, or container failed to start |
| `blocked` | `invalid_target` | URL rejected before execution |
| `failed` | `dns_resolution_failed`, `tls_verification_failed`, `target_navigation_failed`, `browser_error`, `unexpected_error`, `adapter_error` | Target DNS/TLS/reachability failure or worker output parsing failure |

Findings separate the direct observation from its interpretation:

| Category | Severity | Rule |
| --- | --- | --- |
| `form_present` | `info` | Page contains a form |
| `credential_form` | `info` | Page contains a password input |
| `iframe_present` | `info` | Page embeds an iframe |
| `navigation_changed` | `low` | Final URL differs from the requested URL |
| `meta_refresh` | `low` | Page declares a meta refresh |
| `cross_host_form` | `medium` | A form action resolves to a different exact host |
| `non_http_form_action` | `medium` | A form action uses a non-HTTP(S) scheme such as `javascript:` |

Relative and empty form actions are resolved against the final URL with
`urljoin`; host comparison is exact-host only. URLs are sanitized by removing
userinfo, query, and fragment before display. Page title and excerpt are
untrusted text and are rendered with Streamlit plain-text widgets, never
Markdown or HTML. Coverage records what was observed and what was not
(iframe internals, full redirect chain, network, console, screenshot, form
submission), and truncation is explicit.

### Assessment rules

`assess(MLPrediction, EvidenceCollection)` is deterministic and rule-based.
The ML snapshot is immutable and copied by value; the browser collection
cannot mutate the label or probability. Approved levels are:

`not_assessed`, `inconclusive`, `no_strong_configured_signals`,
`review_recommended`, and `elevated`. There is deliberately no `safe` level.

Material findings are `medium` or `high`. Independence is counted by distinct
finding category, not by the number of forms.

| Condition | Level |
| --- | --- |
| Browser not requested | `not_assessed` |
| High finding, or at least two independent medium categories, or ML positive plus one medium category | `elevated` |
| ML positive (including browser failed/timeout with ML positive), or one medium category | `review_recommended` |
| Collected with no material finding and ML negative | `no_strong_configured_signals` |
| Browser failed/timeout/blocked with ML negative | `inconclusive` |

Drivers identify the ML snapshot and material browser findings. Confidence is
categorical (`high`, `medium`, `low`) with a basis string, not a numeric
probability. Caveats and uncertainty list coverage gaps, uncalibrated ML
probability, exact-host limits, and the explicit statement that a
non-elevated result does not mean the page is safe. The combined section
reports no combined numeric score.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHGUARD_OBSCURA_DOCKER` | `docker` | Docker CLI path |
| `PHISHGUARD_OBSCURA_TIMEOUT` | `45` | Outer seconds; navigation timeout is 10 seconds shorter, with a 5-second floor |
| `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` | off | Allow loopback/private targets for controlled fixtures only |
| `PHISHGUARD_OBSCURA_IMAGE` | pinned digest | Operator override for the Obscura image |
| `PHISHGUARD_OBSCURA_NETWORK` | Docker default | Optional bridge network; `host` and `container:` are rejected |

The image defaults to the accepted digest recorded in `browser_inspector.py`.
An explicit constructor argument or `PHISHGUARD_OBSCURA_IMAGE` environment
variable preserves the operator override. Memory and CPU are constructor
parameters; the app does not expose image or resource overrides.

The adapter enforces a 1,000,000-byte stdout cap, rejects wrong JSON types,
caps title/form-action/iframe lists, and reports truncation explicitly. Error
detail strips non-printable characters and redacts URL queries.

## Failure behavior

| Condition | Behavior |
| --- | --- |
| Checkbox off | No Docker call; `not_requested`; combined level `not_assessed` |
| Docker CLI missing | `unavailable`; warning; ML result stays |
| Daemon permission denied | `unavailable`; warning; ML result stays |
| Image missing | `failed` or `unavailable`; warning; ML result stays |
| Invalid or private URL | `blocked`; no container starts |
| Timeout | Container force-removed; `timeout`; ML result stays |
| Malformed or oversized JSON | `failed`; warning; ML result stays |
| Redirect | `final_url` and `navigation_changed` observation |
| Missing page | Returned as an observation, not as a safe verdict |
| Worker failure with ML positive | Combined `review_recommended` from the ML snapshot |
| Worker failure with ML negative | Combined `inconclusive`, not `safe` |

## Security controls implemented in code

- Non-root user, no added capabilities, no privilege escalation.
- Read-only root filesystem with a small tmpfs for `/tmp`.
- Pid, memory, CPU, and wall-clock limits.
- No host mounts, Docker socket, host environment passthrough, or
  host/container network mode.
- URL scheme allowlist, credential rejection, and a literal loopback/private
  IP guard.
- Output length caps, strict JSON type checks, list caps, and explicit truncation flags.
- Error details strip control characters and redact URL queries.
- Browser title, excerpt, and findings are rendered as plain text, not Markdown
  or raw HTML.
- Subprocess argument list, not `shell=True`.
- Container cleanup on both timeout paths: `docker rm -f` after the outer
  subprocess timeout and after Obscura's inner navigation deadline, with
  `--rm` as the normal removal mechanism.
- Browser errors are warnings; they do not raise through the scan path.

## Security limits that remain

- A container is not a virtual machine; it shares the host kernel.
- Page JavaScript executes and can make network requests. The adapter does
  not click or type, but a page can auto-submit a form or contact a tracker.
- The default Docker bridge permits outbound traffic. `--network` can select
  an isolated network, but this project does not create a firewall or egress
  proxy. Production use needs a network policy.
- The host guard rejects literal loopback/private IPs and `localhost`; it
  does not resolve every hostname. Obscura blocks private destinations by
  default, but `--allow-private-network` disables that protection.
- No screenshot means no visual brand or layout analysis.
- Iframe metadata is recorded, but iframe contents are not inspected.
- Form actions are compared by exact host only; no registrable-domain or
  public-suffix logic is applied.
- Coverage is one top-level DOM observation: no full redirect chain, network
  log, console capture, or form submission.
- The model has false positives, including `https://github.com/features/actions`.

## Tests

Automated, no live browser:

- `tests/test_browser_inspector.py`: 13 contract tests for flags, URL
  validation, host-network rejection, parsing, outer subprocess timeout
  cleanup, inner navigation-deadline classification and cleanup, and failure
  mapping.
- `tests/test_app.py` proves the ML result survives a missing Docker binary
  and that a fake successful result renders in its own panel.

Manual, requires Docker and the image:

- `tests/manual_browser_smoke.py` with harmless pages under
  `tests/browser_pages/`. It covers normal, login, suspicious, redirect,
  missing, slow/timeout, and unavailable-worker cases.

Run status: current Medium-integrity Windows runs passed **7/7** controlled cases twice (`20261201-082350-946-BrowserSmoke.json`, `17,459 ms`, exit `0`; `20261201-082720-742-BrowserSmoke.json`, `16,556 ms`, exit `0`), alongside live public verification on `https://www.instagram.com/` (`COMPLETED`, `18` links, `97` scripts, `1` form, `0` iframes, `LOW` confidence) and unreachable target verification on `https://secure-login.account-verify.example/auth/session` (`PARTIAL`, `dns_resolution_failed`). Historical baseline evidence remains in `tools/devrunner/reports/20261125-024910-541-BrowserSmoke.json` (`docs/history/PHASE_3_STATUS.md`). No `phishguard-obscura-*` container remained after any run.

The live page cases exercised the non-root, read-only root filesystem, tmpfs,
resource limits, fixture reachability, DOM parsing, forms, password fields,
meta refresh, and missing-page handling. The timeout case exercised the inner
navigation deadline; the unavailable-worker case exercised the missing-Docker
path. The runner selects the unlabeled base Python 3.12 for this stdlib-only
harness because the project tree inherits a Low label; the venv remains in use
for the app, tests, ML, pip, and training. No labels or Docker permissions were
changed.

## Future CDP route (not implemented)

A persistent worker would use `obscura serve` on `127.0.0.1:9222` with
`OBSCURA_CDP_TOKEN`. A CDP client must send the token as a bearer
authorization header. Obscura documents Playwright/Puppeteer compatibility;
neither is installed or tested here. That route adds screenshots and richer
network data, but also a listening port and session state. It remains
unimplemented and is not part of the accepted one-shot route.

## Attribution

Obscura by h4ckf0r0day, Apache-2.0:
https://github.com/h4ckf0r0day/obscura