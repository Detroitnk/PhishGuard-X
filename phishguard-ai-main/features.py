import ipaddress
import re
import socket
from urllib.parse import urlparse

try:
    from sklearn.base import BaseEstimator, TransformerMixin
except ImportError:  # Allow stdlib-only consumers (e.g. manual_browser_smoke) to import canonicalize_ipv4
    class BaseEstimator:
        pass

    class TransformerMixin:
        pass

# Canonicalize non-standard IPv4 representations
# Handles: octal (0177.0.0.1), hex (0x7f000001, 0x7f.0.0.1), dword (2130706433)
# These all represent 127.0.0.1 but throw ValueError in ipaddress.ip_address()
_CANONICAL_IP_CACHE = {}


def canonicalize_ipv4(host: str) -> str | None:
    """Canonicalize IPv4 address representations.

    Handles:
    - Decimal dotted-quad: 127.0.0.1
    - Octal octets: 0177.0.0.1 -> 127.0.0.1, 012.0.0.1 -> 10.0.0.1
    - Hex octets: 0x7f.0.0.1 -> 127.0.0.1
    - Hex dword: 0x7f000001 -> 127.0.0.1
    - Decimal dword: 2130706433 -> 127.0.0.1
    - Classful short forms: 127.1 -> 127.0.0.1
    """
    if not host or not isinstance(host, str):
        return None
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return None
    if cleaned in _CANONICAL_IP_CACHE:
        return _CANONICAL_IP_CACHE[cleaned]

    # Pre-filter: only strings composed of digits, hex tokens, and dots
    if not re.match(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$", cleaned, re.IGNORECASE):
        _CANONICAL_IP_CACHE[cleaned] = None
        return None

    try:
        packed = socket.inet_aton(cleaned)
        result = socket.inet_ntoa(packed)
        _CANONICAL_IP_CACHE[cleaned] = result
        return result
    except (OSError, ValueError):
        _CANONICAL_IP_CACHE[cleaned] = None
        return None

URL_LENGTH_LIMIT = 2048

URL_FEATURES = [
    "url_length",
    "hostname_length",
    "path_length",
    "count_dots",
    "count_hyphens",
    "count_at",
    "count_question",
    "count_percent",
    "count_equals",
    "count_slash",
    "count_digits",
    "count_subdomains",
    "has_https",
    "has_ip",
    "has_port",
    "has_punycode",
    "has_suspicious_word",
    "has_shortener",
    "has_double_slash_path",
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
}

SUSPICIOUS_WORDS = (
    "login", "verify", "account", "update", "secure",
    "bank", "signin", "password", "confirm", "wallet",
)


def extract_url_features(value: str) -> dict:
    """Extract features from a URL string."""
    raw = (value or "").strip()

    if not raw or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("Enter a URL without spaces or control characters.")

    if len(raw) > URL_LENGTH_LIMIT:
        raise ValueError(f"URL length ({len(raw)}) exceeds maximum allowed length ({URL_LENGTH_LIMIT}).")

    has_leading_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw))
    candidate = raw if has_leading_scheme else "https://" + raw
    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")

    # Canonicalize IPv4 address representations before validation
    # This handles octal (0177.0.0.1), hex (0x7f000001), dword (2130706433)
    canonical = canonicalize_ipv4(hostname)
    if canonical is not None:
        hostname = canonical

    if not hostname or ("." not in hostname and hostname != "localhost"):
        raise ValueError("Enter a valid-looking hostname, such as example.com.")

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    # RFC 3986 path normalization:
    # A bare root slash '/' or empty path represents the root resource (path length 0).
    # Trailing slashes on directory paths (e.g. /explore/) designate the same directory resource.
    path = parsed.path
    if path == "/":
        norm_path = ""
    elif path.endswith("/") and len(path) > 1:
        norm_path = path.rstrip("/")
    else:
        norm_path = path

    norm_url = f"{scheme}://{hostname}{norm_path}"
    if parsed.query:
        norm_url += f"?{parsed.query}"
    if parsed.fragment:
        norm_url += f"#{parsed.fragment}"

    labels = hostname.split(".")
    text = norm_url.lower()

    return {
        "url_length": len(norm_url),
        "hostname_length": len(hostname),
        "path_length": len(norm_path),
        "count_dots": norm_url.count("."),
        "count_hyphens": norm_url.count("-"),
        "count_at": norm_url.count("@"),
        "count_question": norm_url.count("?"),
        "count_percent": norm_url.count("%"),
        "count_equals": norm_url.count("="),
        "count_slash": norm_url.count("/"),
        "count_digits": sum(char.isdigit() for char in norm_url),
        "count_subdomains": max(0, len(labels) - 2),
        "has_https": int(scheme == "https"),
        "has_ip": has_ip,
        "has_port": int(parsed.port is not None),
        "has_punycode": int("xn--" in hostname),
        "has_suspicious_word": int(
            any(word in text for word in SUSPICIOUS_WORDS)
        ),
        "has_shortener": int(hostname in SHORTENERS),
        "has_double_slash_path": int("//" in norm_path),
    }


DERIVED_URL_FEATURES = [
    "ratio_path_url",
    "ratio_host_url",
    "ratio_path_host",
    "density_digits",
    "density_hyphens_url",
    "density_hyphens_host",
    "density_dots_host",
    "host_dots",
    "path_dots",
    "slash_excess",
    "chars_per_path_slash",
    "query_complexity",
    "host_threat_flags",
    "http_risk_interaction",
]


class LexicalRatioFeaturizer(BaseEstimator, TransformerMixin):
    """Derive scale-invariant lexical ratios purely from the 19 base URL features."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        import numpy as np
        import pandas as pd

        if isinstance(X, pd.DataFrame):
            df = X[URL_FEATURES].astype(float)
        else:
            df = pd.DataFrame(X, columns=URL_FEATURES).astype(float)
        url_len = np.maximum(df["url_length"].values, 1.0)
        host_len = np.maximum(df["hostname_length"].values, 1.0)
        path_len = df["path_length"].values
        slash_excess = np.maximum(0.0, df["count_slash"].values - 2.0)
        host_dots = df["count_subdomains"].values + 1.0
        path_dots = np.maximum(0.0, df["count_dots"].values - host_dots)

        extra = np.column_stack([
            path_len / url_len,
            host_len / url_len,
            path_len / host_len,
            df["count_digits"].values / url_len,
            df["count_hyphens"].values / url_len,
            df["count_hyphens"].values / host_len,
            df["count_dots"].values / host_len,
            host_dots,
            path_dots,
            slash_excess,
            path_len / np.maximum(1.0, slash_excess),
            df["count_question"].values + df["count_equals"].values + df["count_percent"].values,
            (
                df["has_ip"].values
                + df["has_port"].values
                + df["has_punycode"].values
                + df["has_shortener"].values
                + df["has_double_slash_path"].values
            ),
            (1.0 - df["has_https"].values) * (
                1.0 + df["has_suspicious_word"].values + df["count_hyphens"].values
            ),
        ])
        return np.hstack([df.values, extra])