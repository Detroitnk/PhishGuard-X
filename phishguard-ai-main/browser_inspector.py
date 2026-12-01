"""Optional browser inspection through a disposable Obscura container.

The worker is a one-shot Docker container using the documented image,
pinned by default to the accepted digest in `OBSCURA_IMAGE`. Nothing in this
module is imported by the ML training path, and the Streamlit app keeps
working when Docker or the image is unavailable.

Only documented Obscura commands and flags are used: ``fetch``, ``--eval``,
``--timeout``, and ``--allow-private-network``. The container is given no
host mounts, no Docker socket, no added capabilities, and no host
environment beyond the two documented navigation limits.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

from features import URL_LENGTH_LIMIT, canonicalize_ipv4

OBSCURA_IMAGE = (
    "h4ckf0r0day/obscura@sha256:"
    "e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a"
)
DEFAULT_DOCKER = "docker"
DEFAULT_TIMEOUT_SECONDS = 45.0
DEFAULT_MEMORY = "4g"
DEFAULT_CPUS = "2"
URL_LENGTH_LIMIT = 2048
MAX_EXCERPT_CHARS = 2000
MAX_TITLE_CHARS = 300
MAX_FORM_ACTIONS = 10
MAX_IFRAMES = 10
MAX_STDOUT_BYTES = 1_000_000

INSPECTION_SCRIPT = r"""
(function () {
  var tamperIndicators = [];

  // 1. Prototype & own-property tampering probe
  try {
    if (Object.prototype.hasOwnProperty.call(document, "querySelectorAll")) {
      tamperIndicators.push("document.querySelectorAll own-property override detected");
    }
    if (Object.prototype.hasOwnProperty.call(document, "forms")) {
      tamperIndicators.push("document.forms own-property override detected");
    }
    if (typeof Document !== "undefined" && Document.prototype && Document.prototype.querySelectorAll) {
      if (String(Document.prototype.querySelectorAll).indexOf("[native code]") === -1) {
        tamperIndicators.push("Document.prototype.querySelectorAll monkey-patched");
      }
    }
    if (typeof Array !== "undefined" && Array.prototype && Array.prototype.slice) {
      if (String(Array.prototype.slice).indexOf("[native code]") === -1) {
        tamperIndicators.push("Array.prototype.slice monkey-patched");
      }
    }
  } catch (e) {
    tamperIndicators.push("Prototype probe exception: " + (e && e.message ? e.message : String(e)));
  }

  // 2. Obtain clean prototypes if possible (Pristine Realm Borrowing)
  var safeQSA = Document.prototype.querySelectorAll;
  var safeGetElementsByTagName = Document.prototype.getElementsByTagName;
  var safeGetAttribute = Element.prototype.getAttribute;
  var safeSlice = Array.prototype.slice;

  try {
    var iframe = document.createElement("iframe");
    iframe.style.display = "none";
    (document.head || document.documentElement || document.body).appendChild(iframe);
    if (iframe.contentWindow && iframe.contentWindow.Document) {
      var idoc = iframe.contentWindow.Document.prototype;
      var iel = iframe.contentWindow.Element.prototype;
      var iarr = iframe.contentWindow.Array.prototype;
      if (idoc && idoc.querySelectorAll) safeQSA = idoc.querySelectorAll;
      if (idoc && idoc.getElementsByTagName) safeGetElementsByTagName = idoc.getElementsByTagName;
      if (iel && iel.getAttribute) safeGetAttribute = iel.getAttribute;
      if (iarr && iarr.slice) safeSlice = iarr.slice;
    }
    if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
  } catch (e) {
    // If iframe creation fails or throws, keep base prototypes
  }

  // Safe DOM traversal fallback
  function walkElements(root, callback) {
    if (!root) return;
    var stack = [root];
    var count = 0;
    while (stack.length > 0 && count < 5000) {
      count++;
      var el = stack.pop();
      if (!el || el.nodeType !== 1) continue;
      try {
        callback(el);
      } catch (e) {}
      var children = el.childNodes;
      if (children) {
        for (var i = children.length - 1; i >= 0; i--) {
          var child = children[i];
          if (child && child.nodeType === 1) {
            stack.push(child);
          }
        }
      }
    }
  }

  // 3. Safe Form Collection (Multi-path & DOM Clobbering Defense)
  var forms = [];
  try {
    if (safeQSA) {
      var qforms = safeQSA.call(document, "form");
      if (qforms) {
        for (var f = 0; f < qforms.length; f++) forms.push(qforms[f]);
      }
    }
  } catch (e) {
    tamperIndicators.push("form querySelectorAll failed");
  }

  if (forms.length === 0) {
    try {
      var dforms = document.forms;
      if (dforms) {
        for (var df = 0; df < dforms.length; df++) forms.push(dforms[df]);
      }
    } catch (e) {
      tamperIndicators.push("document.forms threw exception");
    }
  }

  if (forms.length === 0) {
    try {
      walkElements(document.documentElement, function(node) {
        if (String(node.tagName || node.nodeName).toUpperCase() === "FORM") {
          forms.push(node);
        }
      });
    } catch (e) {}
  }

  var actions = [];
  for (var i = 0; i < forms.length && i < 10; i++) {
    var formEl = forms[i];
    var actionStr = "";
    var methodStr = "get";

    // Defend against DOM clobbering (<input name="action">)
    try {
      if (safeGetAttribute) {
        var a = safeGetAttribute.call(formEl, "action");
        if (a !== null && a !== undefined) actionStr = String(a);
      }
    } catch (e) {}
    if (!actionStr && formEl.attributes) {
      try {
        var attrItem = formEl.attributes.getNamedItem ? formEl.attributes.getNamedItem("action") : formEl.attributes["action"];
        if (attrItem && attrItem.value) actionStr = String(attrItem.value);
      } catch (e) {}
    }
    if (!actionStr) {
      try {
        if (typeof formEl.action === "string") actionStr = formEl.action;
      } catch (e) {}
    }

    try {
      if (safeGetAttribute) {
        var m = safeGetAttribute.call(formEl, "method");
        if (m) methodStr = String(m).toLowerCase();
      }
    } catch (e) {}
    if (methodStr === "get" && typeof formEl.method === "string") {
      methodStr = String(formEl.method).toLowerCase();
    }

    actions.push({
      action: actionStr,
      method: methodStr
    });
  }

  // 4. Safe Password Field Count (Multi-path)
  var passwordCount = 0;
  var qsaPasswordCount = -1;
  try {
    if (safeQSA) {
      var pwNodes = safeQSA.call(document, "input[type=password]");
      if (pwNodes) qsaPasswordCount = pwNodes.length;
    }
  } catch (e) {
    tamperIndicators.push("password querySelectorAll failed");
  }

  var walkPasswordCount = 0;
  try {
    walkElements(document.documentElement, function(node) {
      if (String(node.tagName || node.nodeName).toUpperCase() === "INPUT") {
        var typeVal = "";
        try {
          if (safeGetAttribute) typeVal = safeGetAttribute.call(node, "type");
        } catch (e) {}
        if (!typeVal && typeof node.type === "string") typeVal = node.type;
        if (String(typeVal).toLowerCase() === "password") {
          walkPasswordCount++;
        }
      }
    });
  } catch (e) {}

  if (qsaPasswordCount !== -1 && walkPasswordCount !== qsaPasswordCount) {
    tamperIndicators.push("password field count mismatch: QSA=" + qsaPasswordCount + " vs walk=" + walkPasswordCount);
  }
  passwordCount = Math.max(qsaPasswordCount >= 0 ? qsaPasswordCount : 0, walkPasswordCount);

  // 5. Safe Meta Refresh
  var metaRefresh = false;
  var refreshTarget = "";
  try {
    var metas = [];
    if (safeGetElementsByTagName) {
      metas = safeGetElementsByTagName.call(document, "meta");
    } else if (safeQSA) {
      metas = safeQSA.call(document, "meta");
    }
    for (var j = 0; j < metas.length; j++) {
      var equiv = "";
      try {
        if (safeGetAttribute) equiv = safeGetAttribute.call(metas[j], "http-equiv");
        if (!equiv && metas[j].getAttribute) equiv = metas[j].getAttribute("http-equiv");
      } catch (e) {}
      if (String(equiv).toLowerCase() === "refresh") {
        metaRefresh = true;
        var content = "";
        try {
          if (safeGetAttribute) content = safeGetAttribute.call(metas[j], "content");
          if (!content && metas[j].getAttribute) content = metas[j].getAttribute("content");
        } catch (e) {}
        var match = String(content || "").match(/url\s*=\s*([^;]+)/i);
        if (match) {
          refreshTarget = match[1].trim().replace(/^['"]|['"]$/g, "");
        }
        break;
      }
    }
  } catch (e) {
    tamperIndicators.push("meta refresh probe exception");
  }

  // 6. Safe Iframe Extraction
  var iframes = [];
  var iframeNodes = [];
  try {
    if (safeQSA) {
      var qiframes = safeQSA.call(document, "iframe");
      if (qiframes) {
        for (var k0 = 0; k0 < qiframes.length; k0++) iframeNodes.push(qiframes[k0]);
      }
    }
  } catch (e) {
    tamperIndicators.push("iframe querySelectorAll failed");
  }

  if (iframeNodes.length === 0) {
    try {
      walkElements(document.documentElement, function(node) {
        if (String(node.tagName || node.nodeName).toUpperCase() === "IFRAME") {
          iframeNodes.push(node);
        }
      });
    } catch (e) {}
  }

  for (var k = 0; k < iframeNodes.length && k < 10; k++) {
    var ifr = iframeNodes[k];
    var src = "";
    var title = "";
    var sandbox = "";
    try {
      if (safeGetAttribute) {
        src = safeGetAttribute.call(ifr, "src") || "";
        title = safeGetAttribute.call(ifr, "title") || "";
        sandbox = safeGetAttribute.call(ifr, "sandbox") || "";
      }
    } catch (e) {}
    if (!src && typeof ifr.src === "string") src = ifr.src;
    if (!title && typeof ifr.title === "string") title = ifr.title;
    iframes.push({
      src: String(src || ""),
      title: String(title || ""),
      sandbox: String(sandbox || "")
    });
  }

  // 7. Safe Links
  var linkCount = 0;
  try {
    if (safeQSA) {
      var links = safeQSA.call(document, "a[href]");
      if (links) linkCount = links.length;
    }
  } catch (e) {}
  if (linkCount === 0) {
    try {
      walkElements(document.documentElement, function(node) {
        if (String(node.tagName || node.nodeName).toUpperCase() === "A") {
          var href = null;
          try {
            if (safeGetAttribute) href = safeGetAttribute.call(node, "href");
          } catch (e) {}
          if (!href && typeof node.href === "string") href = node.href;
          if (href) linkCount++;
        }
      });
    } catch (e) {}
  }

  // 8. Safe Scripts
  var scriptCount = 0;
  try {
    if (document.scripts && typeof document.scripts.length === "number") {
      scriptCount = document.scripts.length;
    } else if (safeGetElementsByTagName) {
      scriptCount = safeGetElementsByTagName.call(document, "script").length;
    }
  } catch (e) {}

  // 9. Safe Text & Title
  var bodyText = "";
  try {
    if (document.body) {
      bodyText = document.body.innerText || document.body.textContent || "";
    }
  } catch (e) {}

  var titleText = "";
  try {
    titleText = String(document.title || "");
  } catch (e) {}

  var finalUrl = "";
  try {
    finalUrl = String(location.href);
  } catch (e) {}

  return {
    final_url: finalUrl,
    title: titleText.slice(0, 300),
    title_truncated: titleText.length > 300,
    text_excerpt: String(bodyText).slice(0, 2000),
    text_truncated: String(bodyText).length > 2000,
    form_count: forms.length,
    password_field_count: passwordCount,
    form_actions: actions,
    form_actions_truncated: forms.length > 10,
    link_count: linkCount,
    iframe_count: iframeNodes.length,
    iframes: iframes,
    iframes_truncated: iframeNodes.length > 10,
    meta_refresh: metaRefresh,
    meta_refresh_target: refreshTarget,
    script_count: scriptCount,
    tamper_detected: tamperIndicators.length > 0,
    tamper_indicators: tamperIndicators
  };
})()
"""


class BrowserInspectionError(RuntimeError):
    """The browser worker ran but did not return a usable result."""


class InvalidTargetError(BrowserInspectionError):
    """The target URL is invalid or violates the browser access policy."""


class WorkerUnavailableError(BrowserInspectionError):
    """Docker, the image, or the worker cannot be reached."""


class ContainerStartupError(BrowserInspectionError):
    """Docker was reachable, but the Obscura container failed during startup."""


class InspectionTimeoutError(BrowserInspectionError):
    """The browser worker exceeded the configured deadline."""


class TargetNavigationError(BrowserInspectionError):
    """The isolated browser started, but the remote target could not be navigated."""


class DnsResolutionError(TargetNavigationError):
    """The target hostname failed DNS resolution inside isolated navigation."""


class TlsVerificationError(TargetNavigationError):
    """Target HTTPS TLS handshake or certificate verification failed."""


@dataclass(frozen=True)
class FormAction:
    action: str
    method: str


@dataclass(frozen=True)
class IframeInfo:
    src: str = ""
    title: str = ""
    sandbox: str = ""


@dataclass(frozen=True)
class InspectionResult:
    requested_url: str
    final_url: str
    title: str
    text_excerpt: str
    form_count: int
    password_field_count: int
    form_actions: tuple[FormAction, ...]
    link_count: int
    iframe_count: int
    meta_refresh: bool
    script_count: int
    elapsed_ms: int
    image: str
    iframes: tuple[IframeInfo, ...] = ()
    meta_refresh_target: str = ""
    title_truncated: bool = False
    text_truncated: bool = False
    form_actions_truncated: bool = False
    iframes_truncated: bool = False
    tamper_detected: bool = False
    tamper_indicators: tuple[str, ...] = ()

    @property
    def redirected(self) -> bool:
        return self.final_url.rstrip("/") != self.requested_url.rstrip("/")

    def to_dict(self) -> dict:
        return asdict(self)


def _is_forbidden_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address is in the SSRF deny-set.

    Mirrors Obscura's obscura_ssrf::is_forbidden_ip logic for consistency
    between Python pre-validation and Obscura's connection-time enforcement.
    """
    if address.version == 4:
        return (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address.is_multicast
            or address.is_unspecified
        )
    # IPv6
    # Note: Python's ipaddress module uses is_site_local for unique-local (fc00::/7)
    # and is_unicast_link_local for link-local (fe80::/10)
    if (
        address.is_loopback
        or address.is_unspecified
        or getattr(address, "is_site_local", False)  # unique-local / fc00::/7
        or getattr(address, "is_unicast_link_local", False)  # link-local / fe80::/10
        or address.is_multicast
    ):
        return True
    # Unwrap IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
    # For IPv4-mapped addresses, check the EMBEDDED v4 address, not the v6 wrapper.
    if hasattr(address, "ipv4_mapped") and address.ipv4_mapped is not None:
        return _is_forbidden_address(address.ipv4_mapped)
    # IPv4-compatible (::a.b.c.d) - unwrap via to_ipv4()
    if hasattr(address, "to_ipv4"):
        v4 = address.to_ipv4()
        if v4 is not None:
            return _is_forbidden_address(v4)
    return False


def _clean_url(value: str, allow_private_network: bool) -> str:
    raw = (value or "").strip()
    if not raw or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in raw):
        raise InvalidTargetError("Browser inspection needs a URL without spaces or control characters.")

    if len(raw) > URL_LENGTH_LIMIT:
        raise InvalidTargetError(f"URL length ({len(raw)}) exceeds maximum allowed length ({URL_LENGTH_LIMIT}).")

    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlparse(candidate)
        hostname = parsed.hostname
        username = parsed.username
        password = parsed.password
    except ValueError as error:
        raise InvalidTargetError("Browser inspection needs a valid URL.") from error

    if parsed.scheme.lower() not in {"http", "https"}:
        raise InvalidTargetError("Browser inspection supports only http and https URLs.")
    if not hostname:
        raise InvalidTargetError("Browser inspection needs a valid hostname.")
    if username or password:
        raise InvalidTargetError("Browser inspection does not accept credentials in the URL.")

    host = hostname.lower().rstrip(".")
    if not allow_private_network:
        if host == "localhost" or host.endswith(".localhost"):
            raise InvalidTargetError(
                "Private and loopback targets are disabled for browser inspection."
            )

        # 1. Canonicalize non-standard IPv4 representations (octal, hex, dword)
        canonical_ip = canonicalize_ipv4(host)
        effective_host = canonical_ip if canonical_ip is not None else host

        # 2. Literal IP address check (handles both standard and canonicalized IPv4)
        try:
            address = ipaddress.ip_address(effective_host)
        except ValueError:
            address = None
        if address is not None and _is_forbidden_address(address):
            raise InvalidTargetError(
                "Private and loopback targets are disabled for browser inspection."
            )

        # 3. DNS pre-resolution to catch rebinding and hostname-based private addresses
        # Note: This is a best-effort pre-check; Obscura's SsrfGuardResolver enforces
        # connection-time validation against all resolved IPs (the definitive gate).
        try:
            infos = socket.getaddrinfo(effective_host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for info in infos:
                sockaddr = info[4]
                ip_str = sockaddr[0]
                try:
                    resolved_addr = ipaddress.ip_address(ip_str)
                except ValueError:
                    continue
                if _is_forbidden_address(resolved_addr):
                    raise InvalidTargetError(
                        f"Hostname '{host}' resolves to private/internal address {ip_str}; "
                        "browser inspection is disabled for private targets."
                    )
        except (socket.gaierror, OSError):
            # DNS resolution failed or not available; defer to Obscura's connection-time check
            pass

    return parsed.geturl()


def _error_detail(completed: subprocess.CompletedProcess) -> str:
    detail = completed.stderr or completed.stdout or ""
    detail = "".join(character if character.isprintable() else " " for character in detail)
    detail = re.sub(r"(https?://)[^/\s?#]+@", r"\1[redacted]@", detail)
    detail = re.sub(r"(https?://[^\s?#]+)\?[^\s#]*", r"\1?[redacted]", detail)
    detail = re.sub(r"(https?://[^\s#]+)#[^\s]*", r"\1#[redacted]", detail)
    detail = re.sub(r"(?i)([A-Za-z]:\\Users\\)[^\\\s/]+", r"\1[user]", detail)
    detail = re.sub(r"(/home/)[^/\s]+", r"\1[user]", detail)
    detail = " ".join(detail.split())
    return detail[:500] or f"docker exited with code {completed.returncode}"


def get_process_integrity_level() -> str:
    """Return the current Windows process Mandatory Integrity Level without elevating."""
    if os.name != "nt":
        return "N/A"
    try:
        import ctypes
        from ctypes import wintypes

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
        advapi32.GetSidSubAuthorityCount.restype = ctypes.POINTER(ctypes.c_ubyte)
        advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        advapi32.GetSidSubAuthority.restype = ctypes.POINTER(wintypes.DWORD)

        token = wintypes.HANDLE()
        if advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            try:
                needed = wintypes.DWORD(0)
                advapi32.GetTokenInformation(token, 25, None, 0, ctypes.byref(needed))
                if needed.value > 0:
                    buf = ctypes.create_string_buffer(needed.value)
                    if advapi32.GetTokenInformation(token, 25, buf, needed, ctypes.byref(needed)):
                        sid_ptr = ctypes.c_void_p.from_buffer_copy(buf.raw[: ctypes.sizeof(ctypes.c_void_p)]).value
                        if sid_ptr:
                            count = advapi32.GetSidSubAuthorityCount(sid_ptr)[0]
                            if count > 0:
                                rid = advapi32.GetSidSubAuthority(sid_ptr, count - 1)[0]
                                return {
                                    0x0000: "Untrusted",
                                    0x1000: "Low",
                                    0x2000: "Medium",
                                    0x3000: "High",
                                    0x4000: "System",
                                }.get(int(rid), "Unknown")
            finally:
                kernel32.CloseHandle(token)
    except Exception:
        pass

    try:
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        whoami = os.path.join(system_root, "System32", "whoami.exe")
        completed = subprocess.run([whoami, "/groups"], capture_output=True, text=True, timeout=3, check=False)
        match = re.search(r"S-1-16-(0|4096|8192|12288|16384)", completed.stdout or "")
        if match:
            return {
                "0": "Untrusted",
                "4096": "Low",
                "8192": "Medium",
                "12288": "High",
                "16384": "System",
            }.get(match.group(1), "Unknown")
    except Exception:
        pass
    return "Unknown"


def _candidate_windows_docker_paths() -> list[Path]:
    candidates: list[Path] = []
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidates.append(Path(local_app_data) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe")
    for env_key in ("ProgramFiles", "ProgramW6432"):
        pf = os.environ.get(env_key)
        if pf:
            candidates.append(Path(pf) / "Docker" / "Docker" / "resources" / "bin" / "docker.exe")
    return candidates


def resolve_docker_binary(docker_bin: str | None = None) -> tuple[bool, str]:
    """Locate the Docker CLI without changing PATH or requiring elevation."""
    raw = (docker_bin or os.environ.get("PHISHGUARD_OBSCURA_DOCKER") or DEFAULT_DOCKER).strip()
    if not raw:
        return False, DEFAULT_DOCKER
    if Path(raw).is_file():
        return True, raw
    resolved = shutil.which(raw)
    if resolved:
        return True, resolved
    if raw == DEFAULT_DOCKER and os.name == "nt":
        for candidate in _candidate_windows_docker_paths():
            if candidate.is_file():
                return True, str(candidate)
    return False, raw


@dataclass(frozen=True)
class WorkerReadiness:
    ready: bool
    status: str
    process_integrity: str
    docker_available: bool
    docker_path: str
    daemon_reachable: bool
    image_present: bool
    image: str
    summary: str
    remediation: str


def check_worker_readiness(
    docker_bin: str | None = None,
    image: str | None = None,
    probe_daemon: bool = True,
    runner=None,
) -> WorkerReadiness:
    """Perform a read-only readiness and Windows-integrity check for Obscura."""
    integrity = get_process_integrity_level()
    active_image = (image or os.environ.get("PHISHGUARD_OBSCURA_IMAGE") or OBSCURA_IMAGE).strip() or OBSCURA_IMAGE
    docker_found, resolved_docker = resolve_docker_binary(docker_bin)

    if not docker_found:
        return WorkerReadiness(
            ready=False,
            status="docker_missing",
            process_integrity=integrity,
            docker_available=False,
            docker_path=resolved_docker,
            daemon_reachable=False,
            image_present=False,
            image=active_image,
            summary="Docker CLI Missing",
            remediation="Install Docker Desktop (standard per-user install works without Admin) and ensure docker.exe is reachable.",
        )

    if integrity == "Low":
        return WorkerReadiness(
            ready=False,
            status="low_integrity",
            process_integrity=integrity,
            docker_available=True,
            docker_path=resolved_docker,
            daemon_reachable=False,
            image_present=False,
            image=active_image,
            summary="Blocked: Low Integrity",
            remediation=(
                "This Python process is running at Windows Low Mandatory Level (typically inherited from the "
                "workspace .venv), so Windows blocks access to Docker Desktop's named pipe. Launch as a standard "
                "Medium-integrity user via `phishguard-ai-main\\start_phishguard.ps1` without Administrator elevation."
            ),
        )

    if not probe_daemon:
        return WorkerReadiness(
            ready=True,
            status="cli_only",
            process_integrity=integrity,
            docker_available=True,
            docker_path=resolved_docker,
            daemon_reachable=False,
            image_present=False,
            image=active_image,
            summary="CLI Ready",
            remediation="",
        )

    exec_runner = runner or subprocess.run
    try:
        info_proc = exec_runner(
            [resolved_docker, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
        )
    except Exception as exc:
        detail = str(exc)
        return WorkerReadiness(
            ready=False,
            status="daemon_unreachable",
            process_integrity=integrity,
            docker_available=True,
            docker_path=resolved_docker,
            daemon_reachable=False,
            image_present=False,
            image=active_image,
            summary="Docker Daemon Unreachable",
            remediation=diagnose_worker_failure(detail),
        )

    if info_proc.returncode != 0:
        detail = _error_detail(info_proc)
        return WorkerReadiness(
            ready=False,
            status="daemon_unreachable",
            process_integrity=integrity,
            docker_available=True,
            docker_path=resolved_docker,
            daemon_reachable=False,
            image_present=False,
            image=active_image,
            summary="Daemon Stopped / Denied",
            remediation=diagnose_worker_failure(detail),
        )

    try:
        img_proc = exec_runner(
            [resolved_docker, "image", "inspect", active_image, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=4,
        )
        image_ok = img_proc.returncode == 0
    except Exception:
        image_ok = False

    if not image_ok:
        return WorkerReadiness(
            ready=False,
            status="image_missing",
            process_integrity=integrity,
            docker_available=True,
            docker_path=resolved_docker,
            daemon_reachable=True,
            image_present=False,
            image=active_image,
            summary="Image Not Pulled",
            remediation=(
                f"Pull the pinned Obscura image as a standard user before offline/strict scans: "
                f"`docker pull {active_image}` (or run DevRunner `-Action ObscuraPull -Approve`)."
            ),
        )

    return WorkerReadiness(
        ready=True,
        status="ready",
        process_integrity=integrity,
        docker_available=True,
        docker_path=resolved_docker,
        daemon_reachable=True,
        image_present=True,
        image=active_image,
        summary="Sandbox Ready",
        remediation="",
    )


def _looks_unavailable(detail: str) -> bool:
    lowered = detail.lower()
    if any(
        marker in lowered
        for marker in (
            "permission denied while trying to connect",
            "failed to connect to the docker api",
            "cannot connect to the docker daemon",
            "is the docker daemon running",
            "docker daemon is not running",
            "error during connect",
            "docker: not found",
            "open //./pipe/docker",
            "dockerdesktoplinuxengine",
            "pipe/docker_engine",
            "pipe/docker_cli",
            "unable to find image",
            "no such image",
            "pull access denied",
            "manifest unknown",
        )
    ):
        return True
    if ("npipe://" in lowered or "docker_engine" in lowered) and (
        "access is denied" in lowered or "system cannot find the file" in lowered
    ):
        return True
    return False


def diagnose_worker_failure(detail: str) -> str:
    """Provide human-friendly, actionable diagnostic guidance for Docker worker failures."""
    lowered = (detail or "").lower()
    if (
        ("permission denied" in lowered or "access is denied" in lowered)
        and ("pipe" in lowered or "docker" in lowered or "npipe" in lowered)
    ):
        integrity = get_process_integrity_level()
        if integrity == "Low":
            return (
                "Docker daemon named pipe denied because this Python process is running at Windows Low integrity "
                "(often inherited by .venv inside a Low-labeled workspace). Launch PhishGuard X as a standard "
                "Medium-integrity user via `phishguard-ai-main\\start_phishguard.ps1` (no Administrator required; "
                "do not alter Docker pipe permissions)."
            )
        return (
            "Docker daemon connection refused (permission denied on named pipe). "
            "Action: Ensure Docker Desktop is running under your account and your Windows user is in the "
            "'docker-users' group (no Administrator elevation of PhishGuard X is required)."
        )
    if any(
        m in lowered
        for m in (
            "cannot connect",
            "failed to connect to the docker api",
            "is the docker daemon running",
            "docker daemon is not running",
            "error during connect",
            "open //./pipe/docker",
            "dockerdesktoplinuxengine",
            "pipe/docker_engine",
            "pipe/docker_cli",
        )
    ):
        return (
            "Cannot connect to Docker Desktop engine. "
            "Action: Start Docker Desktop normally as your standard user and wait until it reports 'Engine running'."
        )
    if "not found" in lowered and "docker" in lowered:
        return (
            "Docker executable was not found in system PATH or standard Docker Desktop locations. "
            "Action: Install Docker Desktop or set PHISHGUARD_OBSCURA_DOCKER to docker.exe."
        )
    if "no such image" in lowered or "unable to find image" in lowered or "pull access denied" in lowered:
        return (
            "Obscura container image not found locally. "
            f"Action: Pull the pinned image (`docker pull {OBSCURA_IMAGE}`) before running browser inspection."
        )
    return detail


def _looks_timeout(detail: str, returncode: int | None = None) -> bool:
    """Recognize Obscura's own navigation-deadline and hard-timeout failures.

    The adapter's subprocess timeout is deliberately longer than Obscura's
    inner navigation deadline, so this covers normal timeout paths for slow
    pages without masking container startup errors.
    """
    if returncode == 124:
        return True
    lowered = detail.lower()
    if "navigation exceeded" in lowered and "deadline" in lowered:
        return True
    return any(
        marker in lowered
        for marker in (
            "timed out navigating to",
            "timed out fetching",
            "hard timeout exceeded",
        )
    )


def _looks_container_startup_error(detail: str, returncode: int | None = None) -> bool:
    lowered = detail.lower()
    if returncode in (125, 126, 127):
        return True
    return any(
        marker in lowered
        for marker in (
            "docker: error response from daemon",
            "oci runtime",
            "container_linux.go",
            "executable file not found in $path",
        )
    )


def _looks_ssrf_block(detail: str) -> bool:
    lowered = detail.lower()
    return any(
        marker in lowered
        for marker in (
            "ssrf blocked",
            "access to private/internal",
            "access to localhost domain",
        )
    )


def _classify_navigation_error(detail: str) -> TargetNavigationError | None:
    lowered = detail.lower()
    if any(
        marker in lowered
        for marker in (
            "dns error",
            "failed to lookup address information",
            "name or service not known",
            "nodename nor servname",
            "no such host",
            "temporary failure in name resolution",
            "failed to resolve",
        )
    ):
        return DnsResolutionError(
            "Target domain could not be resolved in DNS (domain is unreachable or reserved, e.g. .example). "
            f"Worker output: {detail}"
        )
    if any(
        marker in lowered
        for marker in (
            "certificate",
            "tls handshake",
            "ssl error",
            "unknown issuer",
            "self signed",
            "self-signed",
            "handshake failure",
            "bad certificate",
            "certverify",
            "invalid peer certificate",
        )
    ):
        return TlsVerificationError(
            f"Target TLS/certificate verification failed during isolated navigation: {detail}"
        )
    if any(
        marker in lowered
        for marker in (
            "failed to navigate to",
            "connection refused",
            "connection reset",
            "network is unreachable",
            "host is unreachable",
            "too many redirects",
            "error sending request",
            "tcp connect error",
            "broken pipe",
            "unexpected status",
        )
    ):
        return TargetNavigationError(
            f"Target site could not be reached during isolated navigation: {detail}"
        )
    return None


def _parse_payload(stdout: str) -> dict:
    text = (stdout or "").strip()
    if not text:
        raise BrowserInspectionError("The browser worker returned no output.")
    if len(text.encode("utf-8", errors="replace")) > MAX_STDOUT_BYTES:
        raise BrowserInspectionError("The browser worker returned an oversized payload.")

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
        for line in reversed(text.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                payload = json.loads(line)
                break
            except json.JSONDecodeError:
                continue
        if payload is None:
            raise BrowserInspectionError("The browser worker returned non-JSON output.")

    if not isinstance(payload, dict):
        raise BrowserInspectionError("The browser worker returned an unexpected result shape.")
    return payload


def _as_int(payload: dict, key: str) -> int:
    value = payload.get(key, 0)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BrowserInspectionError(f"Browser worker field {key!r} must be an integer.")
    return max(0, value)


def _as_bool(payload: dict, key: str) -> bool:
    value = payload.get(key, False)
    if not isinstance(value, bool):
        raise BrowserInspectionError(f"Browser worker field {key!r} must be a boolean.")
    return value


def _as_str(payload: dict, key: str, limit: int, default: str = "") -> str:
    value = payload.get(key, default)
    if not isinstance(value, str):
        raise BrowserInspectionError(f"Browser worker field {key!r} must be a string.")
    return value[:limit]


def _parse_form_actions(payload: dict) -> tuple[tuple[FormAction, ...], bool]:
    raw_actions = payload.get("form_actions", [])
    if not isinstance(raw_actions, list):
        raise BrowserInspectionError("Browser worker field 'form_actions' must be a list.")

    actions = []
    for item in raw_actions[:MAX_FORM_ACTIONS]:
        if not isinstance(item, dict):
            raise BrowserInspectionError("Browser worker form actions must be objects.")
        action = item.get("action", "")
        method = item.get("method", "get")
        if not isinstance(action, str) or not isinstance(method, str):
            raise BrowserInspectionError("Browser worker form action fields must be strings.")
        actions.append(FormAction(action=action[:500], method=method.lower()[:20]))
    truncated = _as_bool(payload, "form_actions_truncated") or len(raw_actions) > MAX_FORM_ACTIONS
    return tuple(actions), truncated


def _parse_iframes(payload: dict) -> tuple[tuple[IframeInfo, ...], bool]:
    raw_iframes = payload.get("iframes", [])
    if not isinstance(raw_iframes, list):
        raise BrowserInspectionError("Browser worker field 'iframes' must be a list.")

    iframes = []
    for item in raw_iframes[:MAX_IFRAMES]:
        if not isinstance(item, dict):
            raise BrowserInspectionError("Browser worker iframe entries must be objects.")
        values = []
        for key in ("src", "title", "sandbox"):
            value = item.get(key, "")
            if not isinstance(value, str):
                raise BrowserInspectionError("Browser worker iframe fields must be strings.")
            values.append(value[:500])
        iframes.append(IframeInfo(src=values[0], title=values[1], sandbox=values[2]))
    truncated = _as_bool(payload, "iframes_truncated") or len(raw_iframes) > MAX_IFRAMES
    return tuple(iframes), truncated


class DockerObscuraInspector:
    """Run one inspection in a disposable, non-root Obscura container."""

    def __init__(
        self,
        docker_bin: str | None = None,
        image: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        memory: str = DEFAULT_MEMORY,
        cpus: str = DEFAULT_CPUS,
        allow_private_network: bool = False,
        network: str | None = None,
        runner=None,
    ) -> None:
        raw_docker = (docker_bin or os.environ.get("PHISHGUARD_OBSCURA_DOCKER", DEFAULT_DOCKER)).strip()
        if not raw_docker or raw_docker.startswith("-") or any(c in raw_docker for c in "\r\n\t"):
            raise BrowserInspectionError("Invalid Docker binary configuration.")
        if runner is None and raw_docker == DEFAULT_DOCKER and shutil.which(raw_docker) is None:
            found, resolved_path = resolve_docker_binary(raw_docker)
            if found:
                raw_docker = resolved_path
        self.docker_bin = raw_docker

        raw_image = (
            image
            or os.environ.get("PHISHGUARD_OBSCURA_IMAGE")
            or OBSCURA_IMAGE
        ).strip()
        if not raw_image or raw_image.startswith("-") or any(c.isspace() for c in raw_image):
            raise BrowserInspectionError("Invalid Obscura container image reference.")
        if not re.fullmatch(r"^[a-zA-Z0-9_./:-]+(@sha256:[a-fA-F0-9]{64})?$", raw_image):
            raise BrowserInspectionError("Invalid Obscura container image syntax.")
        if os.environ.get("PHISHGUARD_REQUIRE_PINNED_IMAGE", "").lower() in ("1", "true", "yes"):
            if "@sha256:" not in raw_image:
                raise BrowserInspectionError(
                    "Production configuration requires an immutable digest pin (@sha256:...) for the Obscura image."
                )
        self.image = raw_image
        self.timeout = max(1.0, float(timeout))
        self.memory = memory
        self.cpus = cpus
        self.allow_private_network = allow_private_network
        self.network = (network or "").strip() or None
        if self.network:
            network_lower = self.network.lower()
            if network_lower == "host" or network_lower.startswith("container:"):
                raise BrowserInspectionError(
                    "Browser inspection refuses host and container network modes."
                )
            # Validate network name format (basic sanity check)
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", self.network):
                raise BrowserInspectionError(
                    "Invalid network name. Use alphanumeric characters, dots, underscores, or hyphens."
                )
        self._runner = runner or subprocess.run

    def build_command(self, url: str) -> tuple[list[str], str]:
        nav_seconds = max(5, int(self.timeout) - 10)
        container_name = "phishguard-obscura-" + uuid.uuid4().hex[:12]
        command = [
            self.docker_bin,
            "run",
            "--rm",
            "--name",
            container_name,
            "--read-only",
            "--user",
            "65532:65532",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=128",
            f"--memory={self.memory}",
            f"--cpus={self.cpus}",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
        ]
        if self.network:
            command.extend(["--network", self.network])
        command.extend([
            "-e",
            f"OBSCURA_NAV_TIMEOUT_MS={nav_seconds * 1000}",
            "-e",
            f"OBSCURA_SCRIPT_DEADLINE_MS={nav_seconds * 1000}",
            self.image,
        ])
        if self.allow_private_network:
            command.append("--allow-private-network")
        command.extend([
            "fetch",
            url,
            "--timeout",
            str(nav_seconds),
            "--eval",
            INSPECTION_SCRIPT,
        ])
        return command, container_name

    def inspect(self, url: str) -> InspectionResult:
        clean_url = _clean_url(url, self.allow_private_network)
        command, container_name = self.build_command(clean_url)
        started = time.monotonic()

        try:
            completed = self._runner(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except FileNotFoundError as error:
            raise WorkerUnavailableError(
                "Docker CLI was not found. Install or start Docker Desktop, then pull "
                f"{self.image}."
            ) from error
        except PermissionError as error:
            raise WorkerUnavailableError(
                "Docker denied access to its daemon. Start Docker Desktop and check "
                "that this shell can reach the Docker pipe."
            ) from error
        except subprocess.TimeoutExpired as error:
            self._remove_container(container_name)
            raise InspectionTimeoutError(
                f"Browser inspection exceeded {self.timeout:.0f} seconds; the worker was stopped."
            ) from error
        except OSError as error:
            raise WorkerUnavailableError(f"Docker could not be started: {error}") from error

        if completed.returncode != 0:
            detail = _error_detail(completed)
            if _looks_timeout(detail, completed.returncode):
                self._remove_container(container_name)
                raise InspectionTimeoutError(
                    f"Obscura worker exceeded its navigation deadline: {detail}"
                ) from None
            if _looks_unavailable(detail):
                raise WorkerUnavailableError(diagnose_worker_failure(detail))
            if _looks_container_startup_error(detail, completed.returncode):
                raise ContainerStartupError(f"Obscura container failed to start: {detail}")
            if _looks_ssrf_block(detail):
                raise InvalidTargetError(f"Browser inspection blocked target by SSRF policy: {detail}")
            nav_err = _classify_navigation_error(detail)
            if nav_err is not None:
                raise nav_err
            raise BrowserInspectionError(f"Obscura worker failed: {detail}")

        payload = _parse_payload(completed.stdout)
        form_actions, actions_truncated = _parse_form_actions(payload)
        iframes, iframes_truncated = _parse_iframes(payload)

        tamper_detected = _as_bool(payload, "tamper_detected") if "tamper_detected" in payload else False
        raw_tamper_indicators = payload.get("tamper_indicators", [])
        if not isinstance(raw_tamper_indicators, (list, tuple)):
            raise BrowserInspectionError("Browser worker field 'tamper_indicators' must be a list.")
        tamper_indicators = tuple(
            _as_str({"ind": str(item)}, "ind", 200) for item in raw_tamper_indicators if item
        )

        return InspectionResult(
            requested_url=clean_url,
            final_url=_as_str(payload, "final_url", 2000, clean_url),
            title=_as_str(payload, "title", MAX_TITLE_CHARS),
            text_excerpt=_as_str(payload, "text_excerpt", MAX_EXCERPT_CHARS),
            form_count=_as_int(payload, "form_count"),
            password_field_count=_as_int(payload, "password_field_count"),
            form_actions=form_actions,
            link_count=_as_int(payload, "link_count"),
            iframe_count=_as_int(payload, "iframe_count"),
            meta_refresh=_as_bool(payload, "meta_refresh"),
            script_count=_as_int(payload, "script_count"),
            elapsed_ms=int((time.monotonic() - started) * 1000),
            image=self.image,
            iframes=iframes,
            meta_refresh_target=_as_str(payload, "meta_refresh_target", 500),
            title_truncated=_as_bool(payload, "title_truncated"),
            text_truncated=_as_bool(payload, "text_truncated"),
            form_actions_truncated=actions_truncated,
            iframes_truncated=iframes_truncated,
            tamper_detected=tamper_detected or bool(tamper_indicators),
            tamper_indicators=tamper_indicators,
        )

    def _remove_container(self, container_name: str) -> None:
        try:
            self._runner(
                [self.docker_bin, "rm", "-f", container_name],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
        except Exception:
            return
