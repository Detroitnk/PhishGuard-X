"""Download and format the PhiUSIIL Phishing URL Dataset (UCI ID 967).

This script downloads dataset 967 from the UCI Machine Learning Repository,
converts the labels to the project convention, verifies cryptographic integrity
against EXPECTED_DATASET_HASH, and saves the result to data/urls.csv.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

import pandas as pd
from ucimlrepo import fetch_ucirepo

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = BASE_DIR / "data" / "urls.csv"

# SHA-256 hash of the canonical UCI 967 dataset layout
EXPECTED_DATASET_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hash of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_dataset_hash(
    path: Path,
    expected_hash: str = EXPECTED_DATASET_HASH,
) -> bool:
    """Verify that path matches expected SHA-256 hash.

    Raises FileNotFoundError if file is missing.
    Raises ValueError if SHA-256 hash does not match expected_hash.
    """
    if not path.exists():
        raise FileNotFoundError(f"Dataset file missing at {path}")
    actual_hash = compute_file_sha256(path)
    if actual_hash != expected_hash:
        raise ValueError(
            f"Dataset integrity verification failed for {path.name}. "
            f"Expected SHA-256 {expected_hash}, computed {actual_hash}."
        )
    return True


def download_dataset(
    output_path: Path | str = DEFAULT_OUTPUT,
    verify_hash: bool = True,
    expected_hash: str = EXPECTED_DATASET_HASH,
) -> Path:
    """Fetch UCI dataset 967, process, optionally verify integrity, and save."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    print("Fetching dataset 967 from UCI Machine Learning Repository...")
    dataset = fetch_ucirepo(id=967)

    urls = dataset.data.features["URL"]
    uci_labels = dataset.data.targets["label"]

    data = pd.DataFrame({
        "url": urls,
        # UCI: 1 = legitimate, 0 = phishing.
        # This project: "legitimate" maps to 0, "phishing" maps to 1.
        "label": uci_labels.map({1: "legitimate", 0: "phishing"}),
    })

    data = data.dropna(subset=["url", "label"])
    data["url"] = data["url"].astype(str).str.strip()
    data = data.drop_duplicates(subset=["url"])

    temp_dest = dest.with_suffix(".tmp")
    data.to_csv(temp_dest, index=False)

    if verify_hash:
        try:
            verify_dataset_hash(temp_dest, expected_hash)
        except ValueError as exc:
            temp_dest.unlink(missing_ok=True)
            raise ValueError(f"Downloaded dataset failed integrity check: {exc}") from exc

    temp_dest.replace(dest)
    print(f"Saved {len(data):,} labeled URLs to {dest}")
    print(data["label"].value_counts())
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download and verify UCI 967 dataset.")
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Target CSV file (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--expected-hash",
        default=EXPECTED_DATASET_HASH,
        help="Expected SHA-256 hash of the dataset",
    )
    parser.add_argument(
        "--skip-hash-check",
        action="store_true",
        default=bool(os.environ.get("PHISHGUARD_SKIP_DATASET_HASH_CHECK")),
        help="Skip SHA-256 integrity verification (not recommended for production)",
    )
    args = parser.parse_args(argv)

    try:
        download_dataset(
            output_path=args.output,
            verify_hash=not args.skip_hash_check,
            expected_hash=args.expected_hash,
        )
        return 0
    except Exception as exc:
        print(f"Dataset download failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
