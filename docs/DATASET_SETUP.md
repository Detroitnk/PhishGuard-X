# Dataset Setup

PhishGuard X uses the PhiUSIIL Phishing URL Dataset from the UCI Machine
Learning Repository (dataset id 967). The full dataset is present locally but
is excluded from version control and is not redistributed with the project.

## Current status

- `phishguard-ai-main/data/urls.csv` exists: 56,854,345 bytes, SHA-256
  `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`.
- It is the raw UCI export, not a hand-written two-column file. `dataset.py`
  detects that layout and converts the inverted UCI labels.
- The real training run used 235,795 rows, removed 425 duplicates, and trained
  on 235,370 rows. The exact metrics are in `PHASE_1_STATUS.md`.
- The dataset remains ignored by Git; do not commit it. Follow the UCI citation
  and licence terms when sharing results.

## Accepted file layouts

`dataset.py` accepts two layouts and validates them before training.

### 1. Processed layout (recommended)

Two columns, produced by `download_dataset.py`:

```csv
url,label
https://www.example.com,legitimate
http://login-verify.example.xyz/signin,phishing
```

- `url` is required. `urls` and `link` are also accepted as column names.
- `label` is required. `labels`, `class`, and `target` are also accepted.
- Labels may be `legitimate` or `phishing` (case-insensitive). The aliases
  `benign`, `good`, `malicious`, `bad`, and `phish` are accepted.
- Numeric labels are interpreted with this project convention:
  `0 = legitimate`, `1 = phishing`.
- **Prefer string labels.** Numeric labels are ambiguous without knowing their
  source, and the raw UCI file uses the opposite convention.

### 2. Raw UCI layout

The full CSV exported by UCI is accepted when it contains the identifying
columns `URLSimilarityIndex`, `IsHTTPS`, and `NoOfSubDomain`. In that layout
the numeric labels are converted explicitly from UCI (`1 = legitimate`,
`0 = phishing`) to the project convention. Training prints that the raw UCI
layout was detected. Do not rename a raw UCI file to a two-column file by
hand without flipping its labels.

## How to obtain the dataset

### Option A - built-in downloader (needs network access)

From `phishguard-ai-main/`:

```powershell
.\.venv\Scripts\python.exe download_dataset.py
```

The script calls `ucimlrepo.fetch_ucirepo(id=967)`, converts labels, removes
duplicate URLs, and writes `data/urls.csv` next to `download_dataset.py`.
This environment blocked the download as an external transfer; run it
yourself only if external downloads are allowed.

### Option B - manual download

1. Open https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
2. Download the dataset CSV from the UCI page.
3. Save it as `phishguard-ai-main/data/urls.csv`.
   The raw full CSV is accepted as-is.
4. Keep the original file and a note of where it came from. The SHA-256 of
   the file used for training is recorded automatically in the artifacts.

## Configuring the dataset path

Resolution order used by `train.py`:

1. `--csv PATH`
2. `PHISHGUARD_DATASET_CSV` environment variable
3. `data/urls.csv` next to `train.py`

Examples:

```powershell
cd phishguard-ai-main
.\.venv\Scripts\python.exe train.py
.\.venv\Scripts\python.exe train.py --csv D:\data\phiusiil.csv
$env:PHISHGUARD_DATASET_CSV = "D:\data\phiusiil.csv"
.\.venv\Scripts\python.exe train.py
```

A relative `--csv` path is resolved against the current directory. The
default `data/urls.csv` is resolved against the directory that contains
`train.py`, so it works from the project root as well.

## Validation behaviour

`dataset.py` fails before training with an actionable message when:

| Condition | Result |
| --- | --- |
| File does not exist | Reports the path, the expected columns, `--csv`, the env var, and the downloader command |
| Path is a directory | Reports that the path is not a file |
| File is empty or unreadable | Reports empty file or the OS error |
| CSV is malformed or not UTF-8 | Reports a CSV or encoding error |
| URL or label column missing | Lists the columns that were found |
| Label value is unknown | Lists the first unknown values |
| Rows lack a URL or label | Drops them; fails if none remain |
| Only one class remains | Fails with the class counts |
| Duplicate URLs | Removed before the split; the count is printed |

A file with fewer than 100 rows is accepted with an instability warning.

## Training

```powershell
cd phishguard-ai-main
.\.venv\Scripts\python.exe train.py
```

Options:

- `--csv PATH` - dataset file.
- `--seed N` - random seed for the split and model (default 42).
- `--test-size F` - held-out fraction of domains (default 0.25).
- `--output-dir DIR` - artifact directory (default `artifacts/`).

The run removes duplicate URLs, groups by registered domain, checks that no
domain appears in both splits, and then trains Logistic Regression and Random
Forest. A test split containing only one class prints a warning; a training
split containing only one class aborts.

## Artifacts

A successful run writes to the output directory:

| File | Contents |
| --- | --- |
| `model.joblib` | Trained Random Forest used by the dashboard |
| `metadata.joblib` | Feature names, metrics, dataset fingerprint, training configuration |
| `metrics.csv` | Accuracy, precision, recall, and F1 per model |
| `training_run.json` | Same metadata in readable JSON |

Metadata records the dataset name and source (PhiUSIIL, UCI dataset 967),
path, SHA-256, row and class counts, duplicate count, label convention, split
sizes, domain counts, domain overlap, seed, test size, timestamp, and Python,
scikit-learn, pandas, and NumPy versions.

## Reproducibility and honesty

- Use the same CSV (compare the recorded SHA-256), seed, and test size to
  reproduce a run.
- Feature extraction is per URL and fits nothing on the full dataset, so the
  split does not leak through feature scaling; the scaler is fit inside the
  training pipeline only.
- Do not report the saved upstream metrics as newly reproduced results. The
  files dated 2026-10-27 in `phishguard-ai-main/artifacts/` come from the
  upstream repository.
- Dataset accuracy is not real-world performance.

## Troubleshooting

**`Dataset not found`** - confirm the file path and run from
`phishguard-ai-main/`, or pass `--csv`.

**`Unrecognized label`** - use `legitimate`/`phishing` strings, or confirm
that numeric labels follow `0 = legitimate`, `1 = phishing`.

**`Dataset must contain both legitimate and phishing URLs`** - the file or
the label mapping is wrong; do not train on it.

**`Training was not started`** - read the dataset error above it; the
command exits with code 2.

**`Domain leakage detected`** - the grouping key is wrong or the file has
unexpected domains; training stops rather than reporting leaked metrics.