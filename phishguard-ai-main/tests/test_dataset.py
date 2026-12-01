"""Tests for dataset loading and validation."""

import os
import shutil
import unittest
import uuid
from pathlib import Path
from unittest import mock

from dataset import (
    DATASET_ENV_VAR,
    DatasetError,
    load_url_dataset,
    resolve_dataset_path,
)

BASE_DIR = Path(__file__).resolve().parent.parent
TMP_ROOT = BASE_DIR / ".test_tmp"


class DatasetTests(unittest.TestCase):
    def setUp(self):
        TMP_ROOT.mkdir(exist_ok=True)
        self.root = TMP_ROOT / f"dataset-{uuid.uuid4().hex[:8]}"
        self.root.mkdir()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, text, name="urls.csv"):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_missing_file_has_actionable_message(self):
        with self.assertRaises(DatasetError) as caught:
            load_url_dataset(self.root / "absent.csv")
        message = str(caught.exception)
        self.assertIn("not found", message)
        self.assertIn("download_dataset.py", message)
        self.assertIn(DATASET_ENV_VAR, message)

    def test_empty_file_is_rejected(self):
        path = self.write("   ")
        with self.assertRaises(DatasetError) as caught:
            load_url_dataset(path)
        self.assertIn("empty", str(caught.exception))

    def test_missing_columns_are_reported(self):
        path = self.write("address,tag\na.com,legitimate\n")
        with self.assertRaises(DatasetError) as caught:
            load_url_dataset(path)
        message = str(caught.exception)
        self.assertIn("URL column", message)
        self.assertIn("address", message)

    def test_unknown_label_is_rejected(self):
        path = self.write("url,label\na.com,maybe\n")
        with self.assertRaises(DatasetError) as caught:
            load_url_dataset(path)
        self.assertIn("Unrecognized label", str(caught.exception))
        self.assertIn("maybe", str(caught.exception))

    def test_project_label_convention_and_deduplication(self):
        path = self.write(
            "url,label\n"
            "a.com,legitimate\n"
            "a.com,phishing\n"
            "b.com,0\n"
            "c.com,1\n"
        )
        data, info = load_url_dataset(path)
        self.assertEqual(info.rows_read, 4)
        self.assertEqual(info.duplicates_removed, 1)
        self.assertEqual(info.rows_used, 3)
        self.assertEqual(info.label_counts, {"legitimate": 2, "phishing": 1})
        self.assertEqual(list(data.columns), ["url", "label", "target"])
        by_url = dict(zip(data["url"], data["target"]))
        self.assertEqual(by_url["a.com"], 0)
        self.assertEqual(by_url["b.com"], 0)
        self.assertEqual(by_url["c.com"], 1)
        self.assertFalse(info.raw_uci_layout)
        self.assertIn("project", info.label_convention)
        self.assertEqual(len(info.sha256), 64)

    def test_raw_uci_layout_converts_inverted_labels(self):
        path = self.write(
            "URL,URLSimilarityIndex,IsHTTPS,NoOfSubDomain,label\n"
            "https://a.com,99,1,1,1\n"
            "https://b.com,10,0,3,0\n"
        )
        data, info = load_url_dataset(path)
        self.assertTrue(info.raw_uci_layout)
        self.assertIn("raw UCI", info.label_convention)
        by_url = dict(zip(data["url"], data["target"]))
        self.assertEqual(by_url["https://a.com"], 0)
        self.assertEqual(by_url["https://b.com"], 1)

    def test_single_class_dataset_is_rejected(self):
        path = self.write("url,label\na.com,legitimate\nb.com,legitimate\n")
        with self.assertRaises(DatasetError) as caught:
            load_url_dataset(path)
        self.assertIn("both legitimate and phishing", str(caught.exception))

    def test_resolve_dataset_path_precedence(self):
        explicit = self.root / "explicit.csv"
        self.assertEqual(resolve_dataset_path(explicit), explicit)
        with mock.patch.dict(os.environ, {DATASET_ENV_VAR: str(self.root / "env.csv")}):
            self.assertEqual(resolve_dataset_path(None), self.root / "env.csv")
            self.assertEqual(resolve_dataset_path(explicit), explicit)
        self.assertEqual(resolve_dataset_path(None), Path("data") / "urls.csv")


if __name__ == "__main__":
    unittest.main()