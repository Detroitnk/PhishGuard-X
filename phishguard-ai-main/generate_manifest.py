"""Generate SHA-256 integrity manifest for PhishGuard AI model artifacts.

Run this script after training or before deployment to compute and record
cryptographic hashes of model.joblib and metadata.joblib in artifacts/manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ARTIFACTS_DIR = BASE_DIR / "artifacts"


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 digest of a binary file."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def generate_manifest(artifacts_dir: Path | str = DEFAULT_ARTIFACTS_DIR) -> dict:
    """Generate and write manifest.json for model artifacts in artifacts_dir."""
    artifacts_path = Path(artifacts_dir)
    model_path = artifacts_path / "model.joblib"
    metadata_path = artifacts_path / "metadata.joblib"

    if not model_path.exists():
        raise FileNotFoundError(f"Model artifact not found at {model_path}")
    if not metadata_path.exists():
        raise FileNotFoundError(f"Metadata artifact not found at {metadata_path}")

    model_hash = compute_sha256(model_path)
    metadata_hash = compute_sha256(metadata_path)

    manifest = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_file": model_path.name,
        "model_hash": model_hash,
        "metadata_file": metadata_path.name,
        "metadata_hash": metadata_hash,
    }

    calibrator_path = artifacts_path / "calibrator.joblib"
    if calibrator_path.exists():
        manifest["calibrator_file"] = calibrator_path.name
        manifest["calibrator_hash"] = compute_sha256(calibrator_path)

    manifest_path = artifacts_path / "manifest.json"
    with manifest_path.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate artifact integrity manifest.")
    parser.add_argument(
        "--artifacts-dir",
        default=str(DEFAULT_ARTIFACTS_DIR),
        help="Path to artifacts directory containing model.joblib and metadata.joblib",
    )
    args = parser.parse_args(argv)

    artifacts_path = Path(args.artifacts_dir)
    print(f"Generating manifest for {artifacts_path}...")
    manifest = generate_manifest(artifacts_path)
    print(f"Model hash:    {manifest['model_hash']}")
    print(f"Metadata hash: {manifest['metadata_hash']}")
    print(f"Manifest written to {artifacts_path / 'manifest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
