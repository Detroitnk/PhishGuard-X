"""Dataset loading and validation for the PhishGuard URL classifier.

The processed dataset produced by download_dataset.py has two columns:

    url,label
    https://example.com,legitimate

Labels are legitimate or phishing. Numeric labels are accepted using this
project convention (0 = legitimate, 1 = phishing).

The raw UCI PhiUSIIL CSV is also accepted when its full feature layout is
detected. UCI uses the opposite convention (1 = legitimate, 0 = phishing),
so those labels are converted explicitly and the file is flagged as a raw
UCI layout. This avoids silently inverting labels.
"""

from __future__ import annotations

import hashlib
import io
import os
import re
from dataclasses import dataclass
from pathlib import Path

import pandas as pd

DEFAULT_DATASET_PATH = Path("data") / "urls.csv"
DEFAULT_SECONDARY_DATASET_PATH = Path("data") / "phishing_site_urls.csv"
DATASET_ENV_VAR = "PHISHGUARD_DATASET_CSV"

PROJECT_LABEL_ALIASES = {
    "legitimate": "legitimate",
    "benign": "legitimate",
    "good": "legitimate",
    "0": "legitimate",
    "phishing": "phishing",
    "phish": "phishing",
    "malicious": "phishing",
    "bad": "phishing",
    "1": "phishing",
}

# The raw dataset maps 1 to legitimate and 0 to phishing.
UCI_LABEL_ALIASES = {
    **PROJECT_LABEL_ALIASES,
    "1": "legitimate",
    "0": "phishing",
}

CANONICAL_TO_TARGET = {"legitimate": 0, "phishing": 1}

URL_COLUMN_ALIASES = ("url", "urls", "link")
LABEL_COLUMN_ALIASES = ("label", "labels", "class", "target")

_RAW_UCI_MARKERS = ("urlsimilarityindex", "ishttps", "noofsubdomain")


class DatasetError(ValueError):
    """Raised when a dataset file is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class DatasetInfo:
    path: str
    sha256: str
    rows_read: int
    rows_complete: int
    rows_used: int
    duplicates_removed: int
    label_counts: dict[str, int]
    raw_uci_layout: bool
    label_convention: str


def resolve_dataset_path(
    explicit: str | Path | None = None,
    default: str | Path = DEFAULT_DATASET_PATH,
) -> Path:
    """Choose the path: CLI value, then env var, then default."""
    if explicit:
        return Path(explicit).expanduser()
    from_env = os.environ.get(DATASET_ENV_VAR)
    if from_env:
        return Path(from_env).expanduser()
    return Path(default).expanduser()


def _missing_file_message(path: Path) -> str:
    return (
        f"Dataset not found: {path}. "
        "Place the PhiUSIIL CSV there with columns url,label, or pass --csv PATH "
        f"or set {DATASET_ENV_VAR}. "
        "The processed file can be created with: python download_dataset.py"
    )


def _column_lookup(columns) -> dict[str, str]:
    lookup: dict[str, str] = {}
    for column in columns:
        lookup.setdefault(str(column).strip().lower(), column)
    return lookup


def _pick_column(lookup: dict[str, str], aliases: tuple[str, ...]) -> str | None:
    for alias in aliases:
        if alias in lookup:
            return lookup[alias]
    return None


def _canonical_labels(labels: pd.Series, aliases: dict[str, str], path: Path) -> pd.Series:
    normalized = labels.astype(str).str.strip().str.lower()
    canonical = normalized.map(aliases)
    unknown = sorted(normalized[canonical.isna()].unique())
    if unknown:
        shown = ", ".join(repr(value) for value in unknown[:5])
        extra = "" if len(unknown) <= 5 else f" (and {len(unknown) - 5} more)"
        raise DatasetError(
            f"Unrecognized label value(s) in {path}: {shown}{extra}. "
            "Expected legitimate/phishing, or 0/1 where 0 means legitimate "
            "and 1 means phishing."
        )
    return canonical


def load_url_dataset(path: str | Path) -> tuple[pd.DataFrame, DatasetInfo]:
    """Load and validate a URL dataset.

    Returns a frame with columns url, label (canonical strings), and target
    (0 = legitimate, 1 = phishing), plus a fingerprint summary. Raises
    DatasetError with an actionable message on any problem.
    """
    path = Path(path).expanduser()

    if not path.exists():
        raise DatasetError(_missing_file_message(path))
    if not path.is_file():
        raise DatasetError(f"Dataset path is not a file: {path}")

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise DatasetError(f"Cannot read dataset {path}: {exc}") from exc

    if not raw_bytes.strip():
        raise DatasetError(f"Dataset file is empty: {path}")

    try:
        data = pd.read_csv(io.BytesIO(raw_bytes), dtype=str, encoding="utf-8-sig")
    except pd.errors.EmptyDataError as exc:
        raise DatasetError(f"Dataset file has no readable CSV content: {path}") from exc
    except pd.errors.ParserError as exc:
        raise DatasetError(f"Dataset is not valid CSV: {path} ({exc})") from exc
    except UnicodeDecodeError as exc:
        raise DatasetError(f"Dataset must be UTF-8 encoded CSV: {path}") from exc

    if data.empty:
        raise DatasetError(f"Dataset has no data rows: {path}")

    lookup = _column_lookup(data.columns)
    url_column = _pick_column(lookup, URL_COLUMN_ALIASES)
    label_column = _pick_column(lookup, LABEL_COLUMN_ALIASES)

    if url_column is None or label_column is None:
        found = ", ".join(str(column) for column in data.columns[:10]) or "none"
        raise DatasetError(
            f"Dataset {path} needs a URL column and a label column. "
            f"Found: {found}. Expected columns: url,label."
        )

    raw_uci_layout = all(marker in lookup for marker in _RAW_UCI_MARKERS)

    rows_read = len(data)
    data = data.dropna(subset=[url_column, label_column]).copy()
    data[url_column] = data[url_column].astype(str).str.strip()
    data = data[data[url_column] != ""]
    rows_complete = len(data)

    if data.empty:
        raise DatasetError(
            f"Dataset {path} has no rows with both a URL and a label. "
            "Check for missing or shifted columns."
        )

    aliases = UCI_LABEL_ALIASES if raw_uci_layout else PROJECT_LABEL_ALIASES
    data["label"] = _canonical_labels(data[label_column], aliases, path)
    data["url"] = data[url_column]

    before_dedup = len(data)
    data = data.drop_duplicates(subset=["url"], keep="first").copy()
    duplicates_removed = before_dedup - len(data)
    data["target"] = data["label"].map(CANONICAL_TO_TARGET).astype(int)

    label_counts = {
        label: int(count)
        for label, count in data["label"].value_counts().sort_index().items()
    }

    if len(label_counts) < 2:
        raise DatasetError(
            f"Dataset {path} must contain both legitimate and phishing URLs; "
            f"found only: {label_counts or 'none'}."
        )

    info = DatasetInfo(
        path=str(path),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        rows_read=rows_read,
        rows_complete=rows_complete,
        rows_used=len(data),
        duplicates_removed=duplicates_removed,
        label_counts=label_counts,
        raw_uci_layout=raw_uci_layout,
        label_convention=(
            "raw UCI: 1 = legitimate, 0 = phishing (converted)"
            if raw_uci_layout
            else "project: 0 = legitimate, 1 = phishing"
        ),
    )

    return data.reset_index(drop=True), info


@dataclass(frozen=True)
class SecondaryDatasetInfo:
    path: str
    sha256: str
    rows_read: int
    malformed_removed: int
    conflicting_urls_removed: int
    duplicates_removed: int
    rows_used: int
    label_counts: dict[str, int]
    schemeless_fraction: float


def load_curated_secondary_dataset(path: str | Path) -> tuple[pd.DataFrame, SecondaryDatasetInfo]:
    """Load and curate the secondary URL corpus (e.g. Kaggle phishing_site_urls.csv).

    Safely excludes whitespace/control-char noise, HTML-escaped or defanged schemes
    (e.g. hxxp://, xhxxp://, &amp;), mid-string scheme artifacts, exact-URL label
    conflicts, and exact duplicates while tracking schemeless provenance.
    """
    resolved = Path(path).expanduser()
    if not resolved.exists() or not resolved.is_file():
        raise DatasetError(f"Secondary dataset not found: {resolved}")

    try:
        raw_bytes = resolved.read_bytes()
    except OSError as exc:
        raise DatasetError(f"Cannot read secondary dataset {resolved}: {exc}") from exc

    if not raw_bytes.strip():
        raise DatasetError(f"Secondary dataset is empty: {resolved}")

    try:
        frame = pd.read_csv(io.BytesIO(raw_bytes), dtype=str, encoding="utf-8-sig")
    except Exception as exc:
        raise DatasetError(f"Secondary dataset is not valid UTF-8 CSV: {resolved} ({exc})") from exc

    lookup = _column_lookup(frame.columns)
    url_col = _pick_column(lookup, URL_COLUMN_ALIASES)
    label_col = _pick_column(lookup, LABEL_COLUMN_ALIASES)
    if url_col is None or label_col is None:
        raise DatasetError(f"Secondary dataset {resolved} requires URL and label columns.")

    rows_read = len(frame)
    frame = frame.dropna(subset=[url_col, label_col]).copy()
    frame["url"] = frame[url_col].astype(str).str.strip()
    frame = frame[frame["url"] != ""].copy()
    frame["label"] = _canonical_labels(frame[label_col], PROJECT_LABEL_ALIASES, resolved)
    frame["target"] = frame["label"].map(CANONICAL_TO_TARGET).astype(int)

    # Curate away malformed / defanged / mid-string scheme URLs
    noise_mask = frame["url"].str.contains(
        r"\s|[\x00-\x1f\x7f]|&amp;|xhxxp://|hxxp://",
        regex=True,
        case=False,
        na=True,
    )
    starts_scheme = frame["url"].str.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", na=False)
    has_scheme_any = frame["url"].str.contains("://", regex=False, na=False)
    mid_scheme_mask = has_scheme_any & ~starts_scheme
    malformed_mask = noise_mask | mid_scheme_mask
    malformed_removed = int(malformed_mask.sum())
    frame = frame[~malformed_mask].copy()

    # Drop exact URLs that carry conflicting good/bad labels
    url_nunique = frame.groupby("url")["target"].nunique()
    conflicting = set(url_nunique[url_nunique > 1].index)
    conflicting_urls_removed = int(frame["url"].isin(conflicting).sum())
    if conflicting:
        frame = frame[~frame["url"].isin(conflicting)].copy()

    before_dedup = len(frame)
    frame = frame.drop_duplicates(subset=["url"], keep="first").copy()
    duplicates_removed = before_dedup - len(frame)

    if frame.empty or frame["target"].nunique() < 2:
        raise DatasetError(f"Curated secondary dataset {resolved} does not contain both classes.")

    label_counts = {
        lbl: int(cnt)
        for lbl, cnt in frame["label"].value_counts().sort_index().items()
    }
    has_scheme = frame["url"].str.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", na=False)
    schemeless_fraction = float((~has_scheme).mean())

    info = SecondaryDatasetInfo(
        path=str(resolved),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        rows_read=rows_read,
        malformed_removed=malformed_removed,
        conflicting_urls_removed=conflicting_urls_removed,
        duplicates_removed=duplicates_removed,
        rows_used=len(frame),
        label_counts=label_counts,
        schemeless_fraction=schemeless_fraction,
    )
    return frame[["url", "label", "target"]].reset_index(drop=True), info