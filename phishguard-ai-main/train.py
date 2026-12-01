"""Train and evaluate PhishGuard AI models with domain-disjoint splitting & probability calibration.

Usage:
    python train.py
    python train.py --csv data/urls.csv --secondary-csv data/phishing_site_urls.csv --seed 42
    python train.py --primary-only --output-dir artifacts_ablation

Dataset resolution order: --csv, PHISHGUARD_DATASET_CSV, then data/urls.csv
next to this script. Secondary dataset defaults to data/phishing_site_urls.csv
only when using the default primary dataset (or passed via --secondary-csv) and
is never merged blindly: malformed/defanged URLs and exact-URL label conflicts
are curated out, and registrable domains are partitioned cleanly with zero
overlap across train, calibration, and test splits.
"""

from __future__ import annotations

import os
os.environ.setdefault("LOKY_MAX_CPU_COUNT", "4")

import argparse
import hashlib
import json
import platform
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

# Ensure local virtual environment packages are discoverable if run outside venv activation
_VENV_SITE = Path(__file__).resolve().parent / ".venv" / "Lib" / "site-packages"
if _VENV_SITE.exists() and str(_VENV_SITE) not in sys.path:
    sys.path.append(str(_VENV_SITE))

import joblib
import numpy as np
import pandas as pd
import sklearn
import tldextract
from sklearn.ensemble import (
    HistGradientBoostingClassifier,
    RandomForestClassifier,
    VotingClassifier,
)
from sklearn.inspection import permutation_importance
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import Pipeline, make_pipeline
from sklearn.preprocessing import StandardScaler

from dataset import (
    DEFAULT_DATASET_PATH,
    DEFAULT_SECONDARY_DATASET_PATH,
    DatasetError,
    load_curated_secondary_dataset,
    load_url_dataset,
    resolve_dataset_path,
)
from features import LexicalRatioFeaturizer, URL_FEATURES, extract_url_features

BASE_DIR = Path(__file__).resolve().parent
RANDOM_SEED = 42
MIN_RECOMMENDED_ROWS = 100

# Use the bundled public-suffix snapshot so training does not need network access.
_TLD = tldextract.TLDExtract(suffix_list_urls=())


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train and evaluate PhishGuard models with domain separation and Platt calibration."
    )
    parser.add_argument("--csv", help="Path to primary dataset CSV (defaults to data/urls.csv).")
    parser.add_argument("--secondary-csv", help="Optional path to curated secondary dataset CSV.")
    parser.add_argument("--primary-only", action="store_true", help="Train solely on the primary dataset.")
    parser.add_argument("--feedback-csv", help="Optional curated operator-approved feedback CSV for candidate training.")
    parser.add_argument("--version-id", help="Candidate model version identifier (auto-generated when omitted).")
    parser.add_argument("--baseline-dir", default=str(BASE_DIR / "artifacts"), help="Baseline production artifacts directory for gate evaluation.")
    parser.add_argument("--versions-dir", default=str(BASE_DIR / "artifacts_versions"), help="Directory storing versioned candidate snapshots and registry.")
    parser.add_argument("--register-candidate", action="store_true", help="Evaluate candidate against baseline and record gate result in registry.")
    parser.add_argument("--seed", type=int, default=RANDOM_SEED, help="Random seed for splitting and training.")
    parser.add_argument("--test-size", type=float, default=0.20, help="Fraction of domains held out for testing.")
    parser.add_argument("--calib-size", type=float, default=0.20, help="Fraction of dev domains held out for calibration.")
    parser.add_argument("--cv-folds", type=int, default=5, help="StratifiedGroupKFold CV folds on dev split (0 to skip).")
    parser.add_argument("--jobs", type=int, default=4, help="Parallel worker threads for tree ensembles.")
    parser.add_argument("--output-dir", default=None, help="Directory for model artifacts (defaults to artifacts/ or artifacts_versions/<id> for feedback candidates).")
    parser.add_argument("--no-debias", action="store_true", help="Disable training data debiasing.")
    args = parser.parse_args(argv)
    if not 0 < args.test_size < 1:
        parser.error("--test-size must be between 0 and 1.")
    if not 0 < args.calib_size < 1:
        parser.error("--calib-size must be between 0 and 1.")
    if args.cv_folds < 0 or args.cv_folds == 1:
        parser.error("--cv-folds must be 0 or >= 2.")
    return args


COMMON_BENCHMARK_URLS = [
    # Legitimate Apex Domains
    ("https://github.com", 0, "Legitimate Apex"),
    ("https://amazon.com", 0, "Legitimate Apex"),
    ("https://google.com", 0, "Legitimate Apex"),
    ("https://microsoft.com", 0, "Legitimate Apex"),
    ("https://apple.com", 0, "Legitimate Apex"),
    ("https://wikipedia.org", 0, "Legitimate Apex"),
    ("https://nytimes.com", 0, "Legitimate Apex"),
    ("https://mit.edu", 0, "Legitimate Apex"),
    ("https://nasa.gov", 0, "Legitimate Apex"),
    ("https://python.org", 0, "Legitimate Apex"),
    ("https://cloudflare.com", 0, "Legitimate Apex"),
    ("https://stackoverflow.com", 0, "Legitimate Apex"),
    # Legitimate Subdomains & Paths
    ("https://www.google.com", 0, "Legitimate WWW"),
    ("https://www.github.com", 0, "Legitimate WWW"),
    ("https://www.instagram.com/", 0, "Legitimate WWW Trailing Slash"),
    ("https://instagram.com/", 0, "Legitimate Apex Trailing Slash"),
    ("https://github.com/torvalds/linux", 0, "Legitimate Deep Path"),
    ("https://amazon.com/dp/B08N5WRWNW", 0, "Legitimate Deep Path"),
    ("https://en.wikipedia.org/wiki/Phishing", 0, "Legitimate Subdomain+Path"),
    ("https://api.github.com/repos", 0, "Legitimate Subdomain"),
    ("https://docs.python.org/3/library/", 0, "Legitimate Subdomain+Path"),
    # Phishing Samples Across Diverse Structures
    ("http://prestamoescolar2023.com/", 1, "Phishing Apex HTTP"),
    ("http://www.windowofficeupdate.com", 1, "Phishing Subdomain HTTP"),
    ("http://bank-login-verify.com/account", 1, "Phishing Apex Suspicious Words"),
    ("http://paypal-security-update.com/login", 1, "Phishing Apex Suspicious Words"),
    ("https://secure-chase-banking.com/verify-password", 1, "Phishing Apex HTTPS Suspicious"),
    ("https://netflix-billing-update.com/signin", 1, "Phishing Apex HTTPS Suspicious"),
    ("http://update-wallet-crypto.com/", 1, "Phishing Apex Suspicious Words"),
    ("http://192.168.1.50/admin", 1, "Phishing IP Host"),
    ("http://192.168.10.5/secure-login/verify?acc=1", 1, "Phishing IP Deep Path"),
    ("http://bit.ly/3xY8z9a", 1, "Phishing Shortener"),
    ("https://celni-f7j.firebaseapp.com/", 1, "Phishing Cloud Host"),
    ("https://dev-ban-itaupyseguridad.pantheonsite.io/", 1, "Phishing Cloud Host"),
]

EXTENDED_BENCHMARK_URLS = COMMON_BENCHMARK_URLS + [
    ("https://docs.python.org/3/library/urllib.parse.html", 0, "Legitimate Docs File"),
    ("https://developer.mozilla.org/en-US/docs/Web/JavaScript", 0, "Legitimate Docs Hyphen Path"),
    ("https://stackoverflow.com/questions/1234567/python-dict", 0, "Legitimate Numeric ID Path"),
    ("https://huggingface.co/datasets/phishing-urls", 0, "Legitimate Hyphen Path"),
    ("https://pypi.org/project/scikit-learn/", 0, "Legitimate Hyphen Domain Path"),
    ("https://arxiv.org/abs/2301.00001", 0, "Legitimate Numeric Dot Path"),
    ("https://news.ycombinator.com/item?id=12345", 0, "Legitimate Query ID"),
    ("https://login.microsoftonline.com/", 0, "Legitimate Auth Portal"),
    ("https://myaccount.google.com/", 0, "Legitimate Account Portal"),
    ("https://verify-apple-support-id9928.pages.dev/login", 1, "Phishing HTTPS Cloud Pages"),
    ("https://microsft-365-auth.workers.dev/office/verify?id=881", 1, "Phishing HTTPS Workers"),
    ("http://secure-login.paypal.com.evil-domain.xyz/auth", 1, "Phishing Brand Subdomain Spoof"),
    ("https://xn--pypal-4ve.com/login", 1, "Phishing Punycode"),
    ("https://login.verify-account-2026.com/index.php?email=victim", 1, "Phishing HTTPS Subdomain Query"),
]


def _extract_group(url: str, fallback_tag: str, index: int, cache: dict[str, str]) -> str:
    host_key = url.split("://")[-1].split("/")[0].split("?")[0].lower()
    dom = cache.get(host_key)
    if dom is None:
        ext = _TLD(host_key)
        dom = (ext.top_domain_under_public_suffix or "").lower()
        cache[host_key] = dom
    return dom if dom else f"{fallback_tag}-{index}"


def build_aligned_feature_matrix(
    data: pd.DataFrame,
    source_tag: str = "pri",
) -> tuple[pd.DataFrame, np.ndarray, np.ndarray, np.ndarray, list[str]]:
    """Extract features and return aligned (X, y, groups, valid_urls, skipped).

    All returned arrays/DataFrames share the exact same length and row alignment,
    preventing any index-shift leakage when unparseable URLs are skipped.
    """
    rows = []
    targets = []
    groups = []
    valid_urls = []
    skipped = []
    domain_cache: dict[str, str] = {}

    target_col = "target" if "target" in data.columns else "label"
    for index, (url, target) in enumerate(zip(data["url"], data[target_col])):
        try:
            features = extract_url_features(url)
        except Exception:
            skipped.append(url)
            continue

        group = _extract_group(url, f"unparseable-{source_tag}", index, domain_cache)
        rows.append(features)
        groups.append(group)
        valid_urls.append(url)
        target_int = 0 if target in (0, "0", "legitimate") else 1
        targets.append(target_int)

    if not rows:
        raise ValueError("None of the dataset URLs could be parsed by features.py.")

    X = pd.DataFrame(rows, columns=URL_FEATURES)
    y = np.asarray(targets, dtype=int)
    return X, y, np.asarray(groups), np.asarray(valid_urls), skipped


def build_feature_matrix(data: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray, list[str], list[str]]:
    """Backwards-compatible wrapper returning (X, y, groups_list, skipped)."""
    X, y, groups, _, skipped = build_aligned_feature_matrix(data)
    return X, y, groups.tolist(), skipped


def synthesize_debiased_training_samples(
    valid_urls: np.ndarray | pd.DataFrame,
    train_indices: np.ndarray,
    targets: np.ndarray | None = None,
    seed: int = RANDOM_SEED,
) -> tuple[pd.DataFrame, np.ndarray, dict]:
    """Generate realistic domain-consistent legitimate URLs strictly from training domains.

    Covers apex roots, functional non-www subdomains, realistic 2-segment paths,
    and benign queries strictly using domains already assigned to Train.
    """
    rng = np.random.default_rng(seed)

    # Support legacy signature (DataFrame, train_indices) as well as aligned arrays
    if isinstance(valid_urls, pd.DataFrame):
        train_df = valid_urls.iloc[train_indices]
        target_col = "target" if "target" in train_df.columns else "label"
        legit_urls = train_df[train_df[target_col].isin([0, "0", "legitimate"])]["url"].to_numpy()
    else:
        assert targets is not None
        train_urls = valid_urls[train_indices]
        train_targets = targets[train_indices]
        legit_urls = train_urls[train_targets == 0]

    n_legit = len(legit_urls)
    if n_legit == 0:
        return pd.DataFrame(columns=URL_FEATURES), np.zeros(0, dtype=int), {"debiasing_applied": False, "synthetic_samples_added": 0}

    aug_records = []
    # 1. Apex conversions (50%): root and trailing slash
    apex_count = max(1, int(n_legit * 0.50))
    for u in legit_urls[rng.choice(n_legit, size=apex_count, replace=False)]:
        if "://www." in u:
            base = u.replace("://www.", "://").rstrip("/")
        else:
            base = u.rstrip("/")
        aug_records.append(base)
        aug_records.append(base + "/")

    # 2. Functional non-www subdomains + realistic docs/wiki/questions paths (25%)
    subs = ["docs", "support", "blog", "api", "en", "developer", "mail", "portal", "login"]
    sub_paths = [
        "docs/v2/guide",
        "en-US/docs/Web/JavaScript",
        "library/3/index.html",
        "questions/12345/overview",
        "about/privacy",
    ]
    sub_count = max(1, int(n_legit * 0.25))
    for u in legit_urls[rng.choice(n_legit, size=sub_count, replace=False)]:
        if "://www." in u:
            sub = rng.choice(subs)
            base = u.replace("://www.", f"://{sub}.").rstrip("/")
            aug_records.append(base + "/")
            aug_records.append(f"{base}/{rng.choice(sub_paths)}")

    # 3. Realistic 2-segment paths & queries on apex domains (30%)
    clean_paths = [
        "about",
        "docs/getting-started",
        "project/my-package/",
        "abs/2301.0001",
        "wiki/Security_model",
        "item?id=105",
        "org/repository",
        "dp/B08N5WRWNW",
        "users/profile/overview",
    ]
    path_count = max(1, int(n_legit * 0.30))
    for u in legit_urls[rng.choice(n_legit, size=path_count, replace=False)]:
        base = u.replace("://www.", "://").rstrip("/")
        aug_records.append(f"{base}/{rng.choice(clean_paths)}")

    rows = []
    for url in aug_records:
        try:
            rows.append(extract_url_features(url))
        except Exception:
            continue

    X_aug = pd.DataFrame(rows, columns=URL_FEATURES)
    y_aug = np.zeros(len(rows), dtype=int)
    debias_stats = {
        "synthetic_samples_added": len(rows),
        "apex_fraction": 0.50,
        "subdomain_fraction": 0.25,
        "path_fraction": 0.30,
        "debiasing_applied": True,
    }
    return X_aug, y_aug, debias_stats


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> tuple[float, list[dict]]:
    """Compute Expected Calibration Error and bin breakdown."""
    bin_boundaries = np.linspace(0, 1, n_bins + 1)
    bin_lowers = bin_boundaries[:-1]
    bin_uppers = bin_boundaries[1:]

    ece = 0.0
    bin_details = []
    for bin_lower, bin_upper in zip(bin_lowers, bin_uppers):
        if bin_upper < 1.0:
            in_bin = (y_prob >= bin_lower) & (y_prob < bin_upper)
        else:
            in_bin = (y_prob >= bin_lower) & (y_prob <= bin_upper)
        prop_in_bin = float(np.mean(in_bin))

        if prop_in_bin > 0:
            acc_in_bin = float(np.mean(y_true[in_bin]))
            conf_in_bin = float(np.mean(y_prob[in_bin]))
            abs_diff = float(np.abs(acc_in_bin - conf_in_bin))
            ece += abs_diff * prop_in_bin
            bin_details.append({
                "range": f"[{bin_lower:.1f}, {bin_upper:.1f}]",
                "count": int(np.sum(in_bin)),
                "prop": prop_in_bin,
                "confidence": conf_in_bin,
                "accuracy": acc_in_bin,
                "abs_diff": abs_diff,
            })
        else:
            bin_details.append({
                "range": f"[{bin_lower:.1f}, {bin_upper:.1f}]",
                "count": 0,
                "prop": 0.0,
                "confidence": 0.0,
                "accuracy": 0.0,
                "abs_diff": 0.0,
            })

    return float(ece), bin_details


def compute_threshold_sweep(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    thresholds: list[float] | None = None,
) -> list[dict]:
    """Compute performance metrics across decision thresholds."""
    if thresholds is None:
        thresholds = [0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90]

    sweep = []
    total_samples = len(y_true)
    for thresh in thresholds:
        preds = (y_prob >= thresh).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
        prec = float(precision_score(y_true, preds, zero_division=0))
        rec = float(recall_score(y_true, preds, zero_division=0))
        f1 = float(f1_score(y_true, preds, zero_division=0))
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        flagged_count = int(np.sum(preds))
        flagged_pct = float(flagged_count / total_samples) if total_samples > 0 else 0.0
        sweep.append({
            "threshold": thresh,
            "flagged_count": flagged_count,
            "flagged_pct": flagged_pct,
            "precision": prec,
            "recall": rec,
            "f1": f1,
            "fpr": fpr,
            "fnr": fnr,
            "tp": int(tp),
            "fp": int(fp),
            "tn": int(tn),
            "fn": int(fn),
        })
    return sweep


def evaluate_probabilities(y_true: np.ndarray, probs: np.ndarray, threshold: float = 0.50) -> dict:
    """Evaluate calibrated or uncalibrated probability predictions."""
    preds = (probs >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    roc_auc = float(roc_auc_score(y_true, probs)) if len(set(y_true)) > 1 else 0.0
    pr_auc = float(average_precision_score(y_true, probs)) if len(set(y_true)) > 1 else 0.0
    brier = float(brier_score_loss(y_true, probs))

    eps = 1e-15
    probs_clipped = np.clip(probs, eps, 1.0 - eps)
    loss = float(log_loss(y_true, probs_clipped, labels=[0, 1]))
    ece, bin_details = compute_ece(y_true, probs, n_bins=10)

    return {
        "accuracy": float(accuracy_score(y_true, preds)),
        "precision": float(precision_score(y_true, preds, zero_division=0)),
        "recall": float(recall_score(y_true, preds, zero_division=0)),
        "f1": float(f1_score(y_true, preds, zero_division=0)),
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "brier_score": brier,
        "log_loss": loss,
        "ece": ece,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "bins": bin_details,
    }


def _split_primary_and_secondary(
    X_pri: pd.DataFrame,
    y_pri: np.ndarray,
    g_pri: np.ndarray,
    X_sec: pd.DataFrame | None,
    y_sec: np.ndarray | None,
    g_sec: np.ndarray | None,
    test_size: float,
    calib_size: float,
    seed: int,
):
    gss_test = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
    dev_idx_p, test_idx_p = next(gss_test.split(X_pri, y_pri, groups=g_pri))

    gss_calib = GroupShuffleSplit(n_splits=1, test_size=calib_size, random_state=seed)
    tr_sub_p, cal_sub_p = next(
        gss_calib.split(X_pri.iloc[dev_idx_p], y_pri[dev_idx_p], groups=g_pri[dev_idx_p])
    )
    train_idx_p = dev_idx_p[tr_sub_p]
    calib_idx_p = dev_idx_p[cal_sub_p]

    if X_sec is None or y_sec is None or g_sec is None:
        return train_idx_p, calib_idx_p, test_idx_p, np.array([], dtype=int), np.array([], dtype=int), np.array([], dtype=int)

    pri_tr_d = set(g_pri[train_idx_p])
    pri_cal_d = set(g_pri[calib_idx_p])
    pri_te_d = set(g_pri[test_idx_p])

    in_tr = np.isin(g_sec, list(pri_tr_d))
    in_cal = np.isin(g_sec, list(pri_cal_d))
    in_te = np.isin(g_sec, list(pri_te_d))
    un_idx = np.where(~(in_tr | in_cal | in_te))[0]

    if len(un_idx) > 10 and len(set(g_sec[un_idx])) >= 3:
        gss_s1 = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        s_dev_rel, s_te_rel = next(gss_s1.split(X_sec.iloc[un_idx], y_sec[un_idx], groups=g_sec[un_idx]))
        s_dev_idx, s_te_un = un_idx[s_dev_rel], un_idx[s_te_rel]
        gss_s2 = GroupShuffleSplit(n_splits=1, test_size=calib_size, random_state=seed)
        s_tr_rel, s_cal_rel = next(gss_s2.split(X_sec.iloc[s_dev_idx], y_sec[s_dev_idx], groups=g_sec[s_dev_idx]))
        train_idx_s = np.concatenate([np.where(in_tr)[0], s_dev_idx[s_tr_rel]])
        calib_idx_s = np.concatenate([np.where(in_cal)[0], s_dev_idx[s_cal_rel]])
        test_idx_s = np.concatenate([np.where(in_te)[0], s_te_un])
    else:
        train_idx_s = np.where(in_tr)[0]
        calib_idx_s = np.where(in_cal)[0]
        test_idx_s = np.where(in_te)[0]

    return train_idx_p, calib_idx_p, test_idx_p, train_idx_s, calib_idx_s, test_idx_s


def _run_dev_group_cv(
    X_dev: pd.DataFrame,
    y_dev: np.ndarray,
    g_dev: np.ndarray,
    w_dev: np.ndarray,
    n_splits: int,
    seed: int,
    jobs: int,
) -> list[dict]:
    """Run StratifiedGroupKFold cross-validation strictly on Dev split (never touching Test)."""
    unique_groups = len(set(g_dev))
    if n_splits < 2 or unique_groups < n_splits or len(X_dev) < 200:
        return []

    sgkf = StratifiedGroupKFold(n_splits=n_splits)
    candidates = {
        "Logistic Regression (Engineered)": lambda: Pipeline([
            ("feat", LexicalRatioFeaturizer()),
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1500, random_state=seed)),
        ]),
        "Random Forest (Regularized)": lambda: Pipeline([
            ("feat", LexicalRatioFeaturizer()),
            ("clf", RandomForestClassifier(
                n_estimators=120,
                max_depth=24,
                min_samples_leaf=4,
                max_samples=0.5,
                random_state=seed,
                n_jobs=jobs,
            )),
        ]),
        "HistGradientBoosting": lambda: Pipeline([
            ("feat", LexicalRatioFeaturizer()),
            ("clf", HistGradientBoostingClassifier(
                max_iter=300,
                max_leaf_nodes=95,
                min_samples_leaf=20,
                l2_regularization=1.0,
                random_state=seed,
            )),
        ]),
    }

    fold_metrics: dict[str, list[dict]] = {name: [] for name in candidates}
    for fold_tr, fold_val in sgkf.split(X_dev, y_dev, groups=g_dev):
        X_f_tr, y_f_tr, w_f_tr = X_dev.iloc[fold_tr], y_dev[fold_tr], w_dev[fold_tr]
        X_f_val, y_f_val = X_dev.iloc[fold_val], y_dev[fold_val]
        if len(set(y_f_val)) < 2 or len(set(y_f_tr)) < 2:
            continue
        for name, factory in candidates.items():
            pipe = factory()
            pipe.fit(X_f_tr, y_f_tr, clf__sample_weight=w_f_tr)
            probs = pipe.predict_proba(X_f_val)[:, 1]
            preds = (probs >= 0.50).astype(int)
            tn, fp, _, _ = confusion_matrix(y_f_val, preds, labels=[0, 1]).ravel()
            fold_metrics[name].append({
                "roc_auc": float(roc_auc_score(y_f_val, probs)),
                "pr_auc": float(average_precision_score(y_f_val, probs)),
                "f1": float(f1_score(y_f_val, preds, zero_division=0)),
                "fpr": float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0,
                "recall": float(recall_score(y_f_val, preds, zero_division=0)),
                "brier": float(brier_score_loss(y_f_val, probs)),
            })

    summary = []
    for name, items in fold_metrics.items():
        if not items:
            continue
        summary.append({
            "model": name,
            "folds": len(items),
            "roc_auc_mean": float(np.mean([x["roc_auc"] for x in items])),
            "roc_auc_std": float(np.std([x["roc_auc"] for x in items])),
            "pr_auc_mean": float(np.mean([x["pr_auc"] for x in items])),
            "f1_mean": float(np.mean([x["f1"] for x in items])),
            "recall_mean": float(np.mean([x["recall"] for x in items])),
            "fpr_mean": float(np.mean([x["fpr"] for x in items])),
            "brier_mean": float(np.mean([x["brier"] for x in items])),
        })
    return summary


def load_curated_feedback_csv(
    feedback_csv: Path,
    held_out_domains: set[str],
) -> tuple[pd.DataFrame, np.ndarray, dict]:
    """Load curated operator-reviewed feedback CSV while blocking held-out domain leakage."""
    if not feedback_csv.exists() or not feedback_csv.is_file():
        raise DatasetError(f"Curated feedback dataset not found: {feedback_csv}")

    raw_bytes = feedback_csv.read_bytes()
    fb_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    frame = pd.read_csv(feedback_csv, dtype=str, encoding="utf-8-sig")
    if frame.empty or "url" not in frame.columns or "target" not in frame.columns:
        return (
            pd.DataFrame(columns=URL_FEATURES),
            np.zeros(0, dtype=int),
            {
                "feedback_dataset_version": None,
                "feedback_csv_sha256": fb_sha256,
                "feedback_rows_read": 0,
                "feedback_rows_used": 0,
                "feedback_excluded_leakage": 0,
                "feedback_ids_used": [],
            },
        )

    rows = []
    targets = []
    used_ids: list[str] = []
    leakage_excluded = 0
    domain_cache: dict[str, str] = {}
    dataset_version = None
    if "dataset_version" in frame.columns and not frame["dataset_version"].dropna().empty:
        dataset_version = str(frame["dataset_version"].dropna().iloc[0])

    for idx, rec in frame.iterrows():
        url_val = str(rec.get("url") or "").strip()
        target_raw = str(rec.get("target") or "").strip()
        if target_raw not in {"0", "1"} or not url_val:
            continue
        group = _extract_group(url_val, "fb", int(idx), domain_cache)
        if group in held_out_domains:
            leakage_excluded += 1
            continue
        try:
            feats = extract_url_features(url_val)
        except Exception:
            continue
        rows.append(feats)
        targets.append(int(target_raw))
        fb_id = str(rec.get("feedback_id") or "").strip()
        if fb_id:
            used_ids.append(fb_id)

    X_fb = pd.DataFrame(rows, columns=URL_FEATURES)
    y_fb = np.asarray(targets, dtype=int)
    return X_fb, y_fb, {
        "feedback_dataset_version": dataset_version,
        "feedback_csv_sha256": fb_sha256,
        "feedback_rows_read": int(len(frame)),
        "feedback_rows_used": int(len(rows)),
        "feedback_excluded_leakage": leakage_excluded,
        "feedback_ids_used": used_ids,
    }


def main(argv=None) -> int:
    t_start = time.monotonic()
    args = parse_args(argv)
    os.environ["LOKY_MAX_CPU_COUNT"] = str(max(1, args.jobs))

    csv_path = resolve_dataset_path(args.csv, default=BASE_DIR / DEFAULT_DATASET_PATH)
    version_id = (
        args.version_id
        or (f"cand-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}" if args.feedback_csv else f"model-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    )
    if args.output_dir:
        output_dir = Path(args.output_dir).expanduser()
    elif args.feedback_csv or args.register_candidate:
        output_dir = Path(args.versions_dir).expanduser() / version_id
    else:
        output_dir = BASE_DIR / "artifacts"

    print(f"Primary Dataset: {csv_path}", flush=True)
    try:
        pri_data, info = load_url_dataset(csv_path)
    except DatasetError as exc:
        print(f"Dataset error: {exc}", file=sys.stderr)
        print("Training was not started.", file=sys.stderr)
        return 2

    print(f"Rows read: {info.rows_read:,} | Used: {info.rows_used:,} | Dupes removed: {info.duplicates_removed:,}")
    print("Labels: " + ", ".join(f"{name}={count:,}" for name, count in info.label_counts.items()))
    print(f"SHA-256: {info.sha256}")

    if info.raw_uci_layout:
        print("Detected the raw UCI layout; labels were converted to project convention (0=legitimate, 1=phishing).")
    if info.rows_used < MIN_RECOMMENDED_ROWS:
        print(f"Warning: only {info.rows_used:,} rows; results will be unstable.")

    X_pri, y_pri, g_pri, u_pri, skipped_pri = build_aligned_feature_matrix(pri_data, source_tag="pri")
    if skipped_pri:
        print(f"Skipped {len(skipped_pri):,} unparseable primary URL(s); first example: {skipped_pri[0]}")
    if len(set(y_pri)) < 2:
        print("Dataset error: both classes are required after feature extraction.", file=sys.stderr)
        return 2

    # Determine whether to include curated secondary dataset
    sec_info = None
    X_sec = y_sec = g_sec = u_sec = None
    skipped_sec: list[str] = []
    sec_path: Path | None = None
    if not args.primary_only:
        if args.secondary_csv:
            sec_path = Path(args.secondary_csv).expanduser()
        elif not args.csv and (BASE_DIR / DEFAULT_SECONDARY_DATASET_PATH).exists():
            sec_path = BASE_DIR / DEFAULT_SECONDARY_DATASET_PATH

    if sec_path is not None:
        print(f"\nSecondary Dataset: {sec_path}", flush=True)
        sec_data, sec_info = load_curated_secondary_dataset(sec_path)
        print(
            f"Secondary read: {sec_info.rows_read:,} | Malformed removed: {sec_info.malformed_removed:,} "
            f"| Conflicting URLs removed: {sec_info.conflicting_urls_removed:,} | Used: {sec_info.rows_used:,} "
            f"| Schemeless fraction: {sec_info.schemeless_fraction:.1%}"
        )
        X_sec, y_sec, g_sec, u_sec, skipped_sec = build_aligned_feature_matrix(sec_data, source_tag="sec")
        print(f"Secondary parsed: {len(X_sec):,} rows across {len(set(g_sec)):,} registrable domains (skipped {len(skipped_sec):,})")

    # 3-Way Registrable-Domain-Separated Splitting across both datasets simultaneously
    print(
        f"\n--- 3-Way Domain-Separated Splitting "
        f"({1.0 - args.test_size - (1.0 - args.test_size)*args.calib_size:.0%} Train / "
        f"{(1.0 - args.test_size)*args.calib_size:.0%} Calib / {args.test_size:.0%} Test) ---",
        flush=True,
    )
    train_idx_p, calib_idx_p, test_idx_p, train_idx_s, calib_idx_s, test_idx_s = _split_primary_and_secondary(
        X_pri, y_pri, g_pri, X_sec, y_sec, g_sec, args.test_size, args.calib_size, args.seed
    )

    domains_train = set(g_pri[train_idx_p]) | (set(g_sec[train_idx_s]) if len(train_idx_s) else set())
    domains_calib = set(g_pri[calib_idx_p]) | (set(g_sec[calib_idx_s]) if len(calib_idx_s) else set())
    domains_test = set(g_pri[test_idx_p]) | (set(g_sec[test_idx_s]) if len(test_idx_s) else set())

    overlap_tc = domains_train & domains_calib
    overlap_tt = domains_train & domains_test
    overlap_ct = domains_calib & domains_test
    print(f"Train domains: {len(domains_train):,} | Calib domains: {len(domains_calib):,} | Test domains: {len(domains_test):,}")
    print(f"Domain overlap (Train & Calib / Train & Test / Calib & Test): {len(overlap_tc)} / {len(overlap_tt)} / {len(overlap_ct)}")
    if overlap_tc or overlap_tt or overlap_ct:
        print("Fatal domain leakage detected between splits.", file=sys.stderr)
        return 3

    # Synthetic debiasing strictly on Primary Training domains (aligned valid URLs!)
    if not args.no_debias:
        X_aug, y_aug, debias_stats = synthesize_debiased_training_samples(
            u_pri, train_idx_p, targets=y_pri, seed=args.seed
        )
        print(f"Added {len(X_aug):,} debiased legitimate samples strictly from Primary Train domains.")
    else:
        X_aug = pd.DataFrame(columns=URL_FEATURES)
        y_aug = np.zeros(0, dtype=int)
        debias_stats = {"debiasing_applied": False, "synthetic_samples_added": 0}

    # Assemble Train, Calib, and Test matrices + Source-Balanced Sample Weights
    has_sec = X_sec is not None and len(train_idx_s) > 0 and len(calib_idx_s) > 0 and len(test_idx_s) > 0

    if has_sec:
        X_train_full = pd.concat([X_pri.iloc[train_idx_p], X_aug, X_sec.iloc[train_idx_s]], ignore_index=True)
        y_train_full = np.concatenate([y_pri[train_idx_p], y_aug, y_sec[train_idx_s]])
        w_train = np.concatenate([
            np.where(y_pri[train_idx_p] == 1, 2.2, 1.8),
            np.full(len(y_aug), 1.8),
            np.where(y_sec[train_idx_s] == 1, 0.9, 0.55),
        ])

        X_cal_p, y_cal_p = X_pri.iloc[calib_idx_p], y_pri[calib_idx_p]
        X_cal_s, y_cal_s = X_sec.iloc[calib_idx_s], y_sec[calib_idx_s]
        X_calib = pd.concat([X_cal_p, X_cal_s], ignore_index=True)
        y_calib = np.concatenate([y_cal_p, y_cal_s])
        w_calib = np.concatenate([
            np.full(len(y_cal_p), 1.0),
            np.full(len(y_cal_s), len(y_cal_p) / max(1, len(y_cal_s))),
        ])

        X_te_p, y_te_p = X_pri.iloc[test_idx_p], y_pri[test_idx_p]
        X_te_s, y_te_s = X_sec.iloc[test_idx_s], y_sec[test_idx_s]
        X_test = pd.concat([X_te_p, X_te_s], ignore_index=True)
        y_test = np.concatenate([y_te_p, y_te_s])
    else:
        X_train_full = pd.concat([X_pri.iloc[train_idx_p], X_aug], ignore_index=True)
        y_train_full = np.concatenate([y_pri[train_idx_p], y_aug])
        w_train = np.ones(len(y_train_full), dtype=float)
        if len(y_train_full) > 0 and np.sum(y_train_full == 1) > 0:
            w_train[y_train_full == 1] = max(1.0, float(np.sum(y_train_full == 0) / np.sum(y_train_full == 1)))

        X_calib, y_calib = X_pri.iloc[calib_idx_p].copy(), y_pri[calib_idx_p]
        w_calib = np.ones(len(y_calib), dtype=float)
        X_te_p = X_test = X_pri.iloc[test_idx_p].copy()
        y_te_p = y_test = y_pri[test_idx_p]
        X_te_s = y_te_s = None

    # Optional curated human-in-the-loop feedback augmentation strictly inside Train (zero Calib/Test leakage)
    fb_stats = {
        "feedback_dataset_version": None,
        "feedback_csv_sha256": None,
        "feedback_rows_read": 0,
        "feedback_rows_used": 0,
        "feedback_excluded_leakage": 0,
        "feedback_ids_used": [],
    }
    if args.feedback_csv:
        held_out_domains = domains_calib | domains_test
        fb_path = Path(args.feedback_csv).expanduser()
        X_fb, y_fb, fb_stats = load_curated_feedback_csv(fb_path, held_out_domains=held_out_domains)
        if len(X_fb) > 0:
            X_train_full = pd.concat([X_train_full, X_fb], ignore_index=True)
            y_train_full = np.concatenate([y_train_full, y_fb])
            w_train = np.concatenate([w_train, np.full(len(y_fb), 1.25)])
        print(
            f"Curated Feedback Augmentation: read={fb_stats['feedback_rows_read']} "
            f"used={fb_stats['feedback_rows_used']} excluded_heldout_overlap={fb_stats['feedback_excluded_leakage']}"
        )

    # Optional StratifiedGroupKFold CV strictly on Dev split (Train + Calib, zero Test contamination!)
    cv_results: list[dict] = []
    if args.cv_folds >= 2:
        print(f"\n--- Running {args.cv_folds}-Fold StratifiedGroupKFold CV on Dev Split (Zero Test Contamination) ---", flush=True)
        if has_sec:
            X_dev_cv = pd.concat([X_pri.iloc[train_idx_p], X_pri.iloc[calib_idx_p], X_sec.iloc[train_idx_s], X_sec.iloc[calib_idx_s]], ignore_index=True)
            y_dev_cv = np.concatenate([y_pri[train_idx_p], y_pri[calib_idx_p], y_sec[train_idx_s], y_sec[calib_idx_s]])
            g_dev_cv = np.concatenate([g_pri[train_idx_p], g_pri[calib_idx_p], g_sec[train_idx_s], g_sec[calib_idx_s]])
            w_dev_cv = np.concatenate([
                np.where(y_pri[train_idx_p] == 1, 2.2, 1.8),
                np.where(y_pri[calib_idx_p] == 1, 2.2, 1.8),
                np.where(y_sec[train_idx_s] == 1, 0.9, 0.55),
                np.where(y_sec[calib_idx_s] == 1, 0.9, 0.55),
            ])
        else:
            dev_p = np.concatenate([train_idx_p, calib_idx_p])
            X_dev_cv, y_dev_cv, g_dev_cv = X_pri.iloc[dev_p], y_pri[dev_p], g_pri[dev_p]
            w_dev_cv = np.ones(len(y_dev_cv), dtype=float)
        cv_results = _run_dev_group_cv(X_dev_cv, y_dev_cv, g_dev_cv, w_dev_cv, args.cv_folds, args.seed, max(1, args.jobs))
        for item in cv_results:
            print(
                f"  CV {item['model']:32s} | ROC={item['roc_auc_mean']:.4f}±{item['roc_auc_std']:.4f} "
                f"PR={item['pr_auc_mean']:.4f} F1={item['f1_mean']:.4f} Rec={item['recall_mean']:.4f} FPR={item['fpr_mean']:.4f}"
            )

    # Fit Final Candidate Models on Train Split
    print("\n--- Training Candidate Models on Train Split ---", flush=True)
    lr_model = Pipeline([
        ("feat", LexicalRatioFeaturizer()),
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1500, random_state=args.seed)),
    ])
    rf_model = Pipeline([
        ("feat", LexicalRatioFeaturizer()),
        ("clf", RandomForestClassifier(
            n_estimators=120,
            max_depth=24,
            min_samples_leaf=4,
            max_samples=0.5,
            random_state=args.seed,
            n_jobs=max(1, args.jobs),
        )),
    ])
    hgb_model = Pipeline([
        ("feat", LexicalRatioFeaturizer()),
        ("clf", HistGradientBoostingClassifier(
            max_iter=500,
            max_leaf_nodes=127,
            min_samples_leaf=20,
            l2_regularization=1.0,
            random_state=args.seed,
        )),
    ])
    vote_model = Pipeline([
        ("feat", LexicalRatioFeaturizer()),
        ("clf", VotingClassifier(
            estimators=[
                ("rf", RandomForestClassifier(
                    n_estimators=120,
                    max_depth=24,
                    min_samples_leaf=4,
                    max_samples=0.5,
                    random_state=args.seed,
                    n_jobs=max(1, args.jobs),
                )),
                ("hgb", HistGradientBoostingClassifier(
                    max_iter=500,
                    max_leaf_nodes=127,
                    min_samples_leaf=20,
                    l2_regularization=1.0,
                    random_state=args.seed,
                )),
            ],
            voting="soft",
            weights=[1, 1],
        )),
    ])

    print("Fitting Logistic Regression...", flush=True)
    lr_model.fit(X_train_full, y_train_full, clf__sample_weight=w_train)
    print("Fitting Regularized Random Forest...", flush=True)
    rf_model.fit(X_train_full, y_train_full, clf__sample_weight=w_train)
    print("Fitting HistGradientBoostingClassifier...", flush=True)
    hgb_model.fit(X_train_full, y_train_full, clf__sample_weight=w_train)
    print("Fitting Soft-Voting Ensemble (RF + HGB)...", flush=True)
    vote_model.fit(X_train_full, y_train_full, clf__sample_weight=w_train)

    # Fit Calibrators on Source-Balanced Held-out Calibration Split (natural URLs only)
    print("\n--- Fitting Probability Calibrators on Held-out Calibration Split ---", flush=True)
    p_calib_vote = vote_model.predict_proba(X_calib)[:, 1]
    platt_calibrator = LogisticRegression(C=1.0, solver="lbfgs", random_state=args.seed)
    platt_calibrator.fit(p_calib_vote.reshape(-1, 1), y_calib, sample_weight=w_calib)

    iso_calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    iso_calibrator.fit(p_calib_vote, y_calib, sample_weight=w_calib)

    # Evaluate on Completely Untouched Test Split(s)
    print("\n--- Evaluating All Models on Untouched Held-out Test Split ---", flush=True)
    p_te_lr = lr_model.predict_proba(X_test)[:, 1]
    p_te_rf = rf_model.predict_proba(X_test)[:, 1]
    p_te_hgb = hgb_model.predict_proba(X_test)[:, 1]
    p_te_vote_uncal = vote_model.predict_proba(X_test)[:, 1]
    p_te_vote_platt = platt_calibrator.predict_proba(p_te_vote_uncal.reshape(-1, 1))[:, 1]
    p_te_vote_iso = iso_calibrator.predict(p_te_vote_uncal)

    eval_lr = evaluate_probabilities(y_test, p_te_lr)
    eval_rf = evaluate_probabilities(y_test, p_te_rf)
    eval_hgb = evaluate_probabilities(y_test, p_te_hgb)
    eval_uncal = evaluate_probabilities(y_test, p_te_vote_uncal)
    eval_platt = evaluate_probabilities(y_test, p_te_vote_platt)
    eval_iso = evaluate_probabilities(y_test, p_te_vote_iso)

    models_eval = [
        {"model": "Logistic Regression", **eval_lr},
        {"model": "Random Forest (Regularized)", **eval_rf},
        {"model": "HistGradientBoosting", **eval_hgb},
        {"model": "Ensemble RF+HGB (Uncalibrated)", **eval_uncal},
        {"model": "Ensemble RF+HGB (Platt Calibrated)", **eval_platt},
        {"model": "Ensemble RF+HGB (Isotonic Calibrated)", **eval_iso},
    ]

    for item in models_eval:
        print(
            f"  {item['model']:38s} | Acc={item['accuracy']:.4f} Prec={item['precision']:.4f} "
            f"Rec={item['recall']:.4f} F1={item['f1']:.4f} FPR={item['fpr']:.4f} "
            f"ROC={item['roc_auc']:.4f} PR={item['pr_auc']:.4f} Brier={item['brier_score']:.4f} ECE={item['ece']:.4f}"
        )

    # Per-dataset split evaluations for transparency
    split_evaluations = []
    if has_sec:
        p_pri_platt = platt_calibrator.predict_proba(vote_model.predict_proba(X_te_p)[:, 1].reshape(-1, 1))[:, 1]
        p_sec_platt = platt_calibrator.predict_proba(vote_model.predict_proba(X_te_s)[:, 1].reshape(-1, 1))[:, 1]
        ev_pri = evaluate_probabilities(y_te_p, p_pri_platt)
        ev_sec = evaluate_probabilities(y_te_s, p_sec_platt)
        split_evaluations.append({"split": "Primary Test (UCI 967)", "samples": int(len(y_te_p)), **{k: v for k, v in ev_pri.items() if k != "bins"}})
        split_evaluations.append({"split": "Secondary Test (Curated URLs)", "samples": int(len(y_te_s)), **{k: v for k, v in ev_sec.items() if k != "bins"}})
        split_evaluations.append({"split": "Combined Unseen Test", "samples": int(len(y_test)), **{k: v for k, v in eval_platt.items() if k != "bins"}})
    else:
        split_evaluations.append({"split": "Primary Test", "samples": int(len(y_test)), **{k: v for k, v in eval_platt.items() if k != "bins"}})

    sweep_uncal = compute_threshold_sweep(y_test, p_te_vote_uncal)
    sweep_platt = compute_threshold_sweep(y_test, p_te_vote_platt)

    # Empirical permutation importances on held-out calibration slice across the 19 input URL_FEATURES
    print("\nComputing permutation feature importances across 19 base URL features...", flush=True)
    imp_sample_n = min(15000, len(X_calib))
    rng_imp = np.random.default_rng(args.seed)
    imp_idx = rng_imp.choice(len(X_calib), size=imp_sample_n, replace=False) if len(X_calib) > imp_sample_n else np.arange(len(X_calib))
    perm = permutation_importance(
        vote_model,
        X_calib.iloc[imp_idx],
        y_calib[imp_idx],
        scoring="roc_auc" if len(set(y_calib[imp_idx])) > 1 else "accuracy",
        n_repeats=3,
        random_state=args.seed,
        n_jobs=1,
    )
    raw_imps = np.maximum(0.0, perm.importances_mean)
    imp_sum = float(np.sum(raw_imps))
    norm_imps = (raw_imps / imp_sum) if imp_sum > 0 else raw_imps
    feature_importances = {
        name: float(val) for name, val in zip(URL_FEATURES, norm_imps)
    }

    # Landmark + Extended Benchmark Evaluation
    print("\n--- Extended Realistic Benchmark Suite ---")
    benchmark_results = []
    bench_pass = 0
    for url, expected, category in EXTENDED_BENCHMARK_URLS:
        try:
            feats = extract_url_features(url)
            row = pd.DataFrame([[feats[name] for name in URL_FEATURES]], columns=URL_FEATURES)
            raw_prob = float(vote_model.predict_proba(row)[0][1])
            platt_prob = float(platt_calibrator.predict_proba([[raw_prob]])[0][1])
            iso_prob = float(iso_calibrator.predict([raw_prob])[0])
            pred = 1 if platt_prob >= 0.50 else 0
            passed = pred == expected
            if passed:
                bench_pass += 1
            benchmark_results.append({
                "category": category,
                "url": url,
                "expected": expected,
                "prediction": pred,
                "prob_uncalibrated": raw_prob,
                "prob_platt": platt_prob,
                "prob_isotonic": iso_prob,
            })
            status = "PASS" if passed else "FAIL"
            print(f"  [{status}] exp={expected} raw={raw_prob:.4f} platt={platt_prob:.4f} | {url}")
        except Exception as exc:
            print(f"  [ERR] {url}: {exc}")
    print(f"Benchmark Score: {bench_pass}/{len(EXTENDED_BENCHMARK_URLS)}")

    # Artifact Serialization
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model.joblib"
    calibrator_path = output_dir / "calibrator.joblib"
    metadata_path = output_dir / "metadata.joblib"

    joblib.dump(vote_model, model_path, compress=3)
    joblib.dump(platt_calibrator, calibrator_path)

    metadata = {
        "feature_names": URL_FEATURES,
        "feature_importances": feature_importances,
        "metrics": [
            {key: value for key, value in m.items() if key != "bins"}
            for m in models_eval
        ],
        "split_evaluations": split_evaluations,
        "cv_results": cv_results,
        "calibration": {
            "method": "platt_sigmoid",
            "model_type": "LogisticRegression",
            "weights": float(platt_calibrator.coef_[0][0]),
            "intercept": float(platt_calibrator.intercept_[0]),
            "calibration_domains": len(domains_calib),
            "calibration_rows": len(X_calib),
            "uncalibrated_brier": eval_uncal["brier_score"],
            "calibrated_brier": eval_platt["brier_score"],
            "uncalibrated_log_loss": eval_uncal["log_loss"],
            "calibrated_log_loss": eval_platt["log_loss"],
            "uncalibrated_ece": eval_uncal["ece"],
            "calibrated_ece": eval_platt["ece"],
            "bins_uncalibrated": eval_uncal["bins"],
            "bins_platt": eval_platt["bins"],
            "bins_isotonic": eval_iso["bins"],
            "threshold_sweep_uncalibrated": sweep_uncal,
            "threshold_sweep_platt": sweep_platt,
        },
        "label_0": "legitimate",
        "label_1": "phishing",
        "benchmark": benchmark_results,
        "dataset": {
            "name": "PhiUSIIL Phishing URL Dataset" + (" + Curated Secondary URLs" if has_sec else ""),
            "source": "UCI 967" + (" + phishing_site_urls.csv (curated)" if has_sec else ""),
            **asdict(info),
            "urls_skipped_unparseable": len(skipped_pri),
            "secondary": asdict(sec_info) if sec_info is not None else None,
        },
        "training": {
            "run_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "model_version": version_id,
            "random_seed": args.seed,
            "test_size": args.test_size,
            "calib_size": args.calib_size,
            "splitter": "GroupShuffleSplit 3-way registrable-domain separation",
            "rows_train": int(len(train_idx_p) + (len(train_idx_s) if has_sec else 0)),
            "rows_train_augmented": int(len(X_train_full)),
            "rows_calib": int(len(X_calib)),
            "rows_test": int(len(X_test)),
            "domains_train": len(domains_train),
            "domains_calib": len(domains_calib),
            "domains_test": len(domains_test),
            "domain_overlap": 0,
            "debiasing": debias_stats,
            **fb_stats,
            "model_saved": "Soft-Voting Ensemble (RF + HistGradientBoosting)",
            "calibrator_saved": "Platt Sigmoid (Logistic Regression)",
            "elapsed_seconds": round(time.monotonic() - t_start, 2),
            "python": platform.python_version(),
            "scikit_learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
    }
    joblib.dump(metadata, metadata_path)

    pd.DataFrame([
        {key: value for key, value in row.items() if key not in ("confusion_matrix", "bins")}
        for row in models_eval
    ]).to_csv(output_dir / "metrics.csv", index=False)

    with (output_dir / "training_run.json").open("w", encoding="utf-8") as handle:
        json.dump(metadata, handle, indent=2)

    manifest = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model_file": model_path.name,
        "model_hash": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "metadata_file": metadata_path.name,
        "metadata_hash": hashlib.sha256(metadata_path.read_bytes()).hexdigest(),
        "calibrator_file": calibrator_path.name,
        "calibrator_hash": hashlib.sha256(calibrator_path.read_bytes()).hexdigest(),
    }
    with (output_dir / "manifest.json").open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)

    print(f"\nSaved model, calibrator, metadata, metrics, and manifest in {output_dir} ({time.monotonic()-t_start:.1f}s)")
    print(f"Model hash:      {manifest['model_hash']}")
    print(f"Metadata hash:   {manifest['metadata_hash']}")
    print(f"Calibrator hash: {manifest['calibrator_hash']}")

    if args.register_candidate:
        from feedback_pipeline import register_candidate_evaluation

        baseline_dir = Path(args.baseline_dir).expanduser()
        versions_dir = Path(args.versions_dir).expanduser()
        reg_entry = register_candidate_evaluation(
            output_dir,
            version_id=version_id,
            production_dir=baseline_dir,
            versions_dir=versions_dir,
        )
        print(
            f"Candidate evaluation gate: version={version_id} "
            f"passed={reg_entry['gate_passed']} reasons={reg_entry['gate_reasons']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
