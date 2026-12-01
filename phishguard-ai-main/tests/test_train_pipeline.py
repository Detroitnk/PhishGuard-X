import hashlib
import json
import os
import shutil
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

os.environ.setdefault("LOKY_MAX_CPU_COUNT", "4")

import numpy as np
import pandas as pd

PROJECT_DIR = Path(__file__).resolve().parent.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import dataset  # noqa: E402
import features  # noqa: E402
import train  # noqa: E402

TMP_ROOT = PROJECT_DIR / ".test_tmp_train_pipeline"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TrainPipelineTests(unittest.TestCase):
    def setUp(self):
        TMP_ROOT.mkdir(parents=True, exist_ok=True)
        self.work_dir = TMP_ROOT / f"run_{uuid.uuid4().hex[:10]}"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.work_dir, ignore_errors=True)
        if TMP_ROOT.exists() and not any(TMP_ROOT.iterdir()):
            TMP_ROOT.rmdir()

    def test_schemeless_url_with_query_scheme_matches_explicit_https(self):
        """Schemeless URLs containing '://' in query params should behave identically to explicit https://."""
        f_schemeless = features.extract_url_features("example.com/path?next=https://x.com")
        f_explicit = features.extract_url_features("https://example.com/path?next=https://x.com")
        self.assertEqual(f_schemeless, f_explicit)

    def test_lexical_ratio_featurizer_preserves_19_base_features_and_shape(self):
        """Base schema remains 19 columns while LexicalRatioFeaturizer appends 14 derived features."""
        self.assertEqual(len(features.URL_FEATURES), 19)
        self.assertEqual(len(features.DERIVED_URL_FEATURES), 14)

        rows = [
            features.extract_url_features("https://docs.python.org/3/library/"),
            features.extract_url_features("http://192.168.1.50/login/verify?id=991"),
        ]
        df = pd.DataFrame([[r[col] for col in features.URL_FEATURES] for r in rows], columns=features.URL_FEATURES)

        featurizer = features.LexicalRatioFeaturizer()
        transformed = featurizer.transform(df)
        self.assertIsInstance(transformed, np.ndarray)
        self.assertEqual(transformed.shape, (2, 19 + len(features.DERIVED_URL_FEATURES)))
        np.testing.assert_allclose(transformed[:, :19], df.to_numpy(dtype=float))

    def test_load_curated_secondary_dataset_filters_malformed_and_conflicts(self):
        """Secondary loader removes defanged, whitespace/HTML-corrupted, duplicate, and conflicting URLs."""
        sec_csv = self.work_dir / "secondary.csv"
        sec_csv.write_text(
            "URL,Label\n"
            "example.com/a,good\n"
            "example.com/a,good\n"
            "evil.com/login,bad\n"
            "conflict.com/x,good\n"
            "conflict.com/x,bad\n"
            "xhxxp://defang.com/p,bad\n"
            "bad url with space,good\n"
            "html.example/p?a=1&amp;b=2,bad\n",
            encoding="utf-8",
        )

        df, info = dataset.load_curated_secondary_dataset(sec_csv)
        self.assertEqual(list(df.columns), ["url", "label", "target"])
        self.assertEqual(len(df), 2)
        self.assertEqual(set(df["url"]), {"example.com/a", "evil.com/login"})
        self.assertEqual(info.rows_read, 8)
        self.assertGreaterEqual(info.malformed_removed, 2)
        self.assertEqual(info.conflicting_urls_removed, 2)
        self.assertGreaterEqual(info.duplicates_removed, 1)
        self.assertEqual(info.rows_used, 2)
        self.assertEqual(info.label_counts, {"legitimate": 1, "phishing": 1})

    def test_build_aligned_feature_matrix_prevents_index_shift_leakage(self):
        """Dropping an unparseable row keeps X, targets, domains, and valid URLs strictly aligned."""
        df = pd.DataFrame(
            {
                "url": [
                    "::::unparseable_row_zero",
                    "https://train-benign.org/docs/intro",
                    "http://train-phish.net/login",
                    "https://heldout-test.org/profile",
                ],
                "target": [1, 0, 1, 0],
            }
        )

        X, y, domains, valid_urls, failed = train.build_aligned_feature_matrix(df, "pri")
        self.assertEqual(len(failed), 1)
        self.assertEqual(len(X), 3)
        self.assertEqual(y.tolist(), [0, 1, 0])
        self.assertEqual(domains.tolist(), ["train-benign.org", "train-phish.net", "heldout-test.org"])
        self.assertEqual(valid_urls[0], "https://train-benign.org/docs/intro")

        # Synthesize strictly from index 0 (train-benign.org); heldout-test.org (index 2) stays untouched.
        syn_df, syn_y, syn_stats = train.synthesize_debiased_training_samples(
            valid_urls,
            np.array([0]),
            targets=y,
            seed=42,
        )
        self.assertGreaterEqual(len(syn_df), 1)
        self.assertEqual(len(syn_df), len(syn_y))
        self.assertTrue(all(int(v) == 0 for v in syn_y.tolist()))
        self.assertEqual(syn_stats["synthetic_samples_added"], len(syn_df))

        # Selecting only phishing row index 1 produces zero synthetic legitimate rows.
        syn_phish_df, syn_phish_y, syn_phish_stats = train.synthesize_debiased_training_samples(
            valid_urls,
            np.array([1]),
            targets=y,
            seed=42,
        )
        self.assertEqual(len(syn_phish_df), 0)
        self.assertEqual(len(syn_phish_y), 0)
        self.assertEqual(syn_phish_stats["synthetic_samples_added"], 0)

    def test_end_to_end_train_main_primary_only_and_manifest_integrity(self):
        """Run end-to-end synthetic primary-only training and verify artifacts, telemetry, and SHA-256 manifest."""
        rows = []
        for i in range(30):
            rows.append((f"https://www.legit-site-{i}.org/home/page{i}", "legitimate"))
            rows.append((f"http://192.168.{(i // 5) + 1}.{i + 10}/verify-login-{i}/auth?id={i}", "phishing"))

        primary_csv = self.work_dir / "primary.csv"
        pd.DataFrame(rows, columns=["url", "label"]).to_csv(primary_csv, index=False)

        out_dir = self.work_dir / "artifacts_out"
        exit_code = train.main(
            [
                "--csv",
                str(primary_csv),
                "--primary-only",
                "--cv-folds",
                "2",
                "--output-dir",
                str(out_dir),
            ]
        )
        self.assertEqual(exit_code, 0)

        for fname in ("model.joblib", "calibrator.joblib", "metadata.joblib", "manifest.json", "metrics.csv", "training_run.json"):
            self.assertTrue((out_dir / fname).exists(), f"Missing trained output {fname}")

        manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
        for file_key, hash_key in (
            ("model_file", "model_hash"),
            ("calibrator_file", "calibrator_hash"),
            ("metadata_file", "metadata_hash"),
        ):
            self.assertEqual(manifest[hash_key], _sha256_file(out_dir / manifest[file_key]))

        run_report = json.loads((out_dir / "training_run.json").read_text(encoding="utf-8"))
        self.assertEqual(run_report["training"]["domain_overlap"], 0)
        self.assertEqual(len(run_report["metrics"]), 6)
        self.assertEqual(len(run_report["split_evaluations"]), 1)
        self.assertIsInstance(run_report["cv_results"], list)

    def test_production_manifest_matches_promoted_artifacts(self):
        """Promoted artifacts directory must pass exact SHA-256 verification against manifest.json."""
        artifacts_dir = PROJECT_DIR / "artifacts"
        manifest = json.loads((artifacts_dir / "manifest.json").read_text(encoding="utf-8"))
        for file_key, hash_key in (
            ("model_file", "model_hash"),
            ("calibrator_file", "calibrator_hash"),
            ("metadata_file", "metadata_hash"),
        ):
            expected = manifest[hash_key]
            actual = _sha256_file(artifacts_dir / manifest[file_key])
            self.assertEqual(actual, expected, f"Manifest hash mismatch for {manifest[file_key]}")

    def test_features_imports_cleanly_without_sklearn(self):
        """Regression test: features.py stdlib fallback must not fail with duplicate object base class."""
        code = (
            "import builtins, sys; "
            "real_import = builtins.__import__; "
            "builtins.__import__ = lambda name, *a, **kw: (_ for _ in ()).throw(ImportError('blocked sklearn')) "
            "if name == 'sklearn' or name.startswith('sklearn.') else real_import(name, *a, **kw); "
            f"sys.path.insert(0, {str(PROJECT_DIR)!r}); "
            "import features; "
            "assert features.canonicalize_ipv4('0x7f000001') == '127.0.0.1'"
        )
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")


if __name__ == "__main__":
    unittest.main()
