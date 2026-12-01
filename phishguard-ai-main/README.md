# PhishGuard AI

A Streamlit demo that classifies URLs as likely legitimate or phishing using
19 lexical URL features and a locally trained Random Forest. An optional
Obscura Docker worker adds rendered-page evidence without changing the model
score, and a separate deterministic layer combines the two evidence streams
with explicit drivers and caveats.

## Features

- URL scanner with a model score and structural checks.
- Logistic Regression and Random Forest comparison.
- Domain-grouped train/test split with a zero-overlap check.
- Feature-importance display.
- Optional, off-by-default browser inspection through a disposable
  non-root container. It fails safely when Docker or Obscura is absent.
- Separate ML Prediction, Browser Evidence, and Combined Risk Assessment
  sections with no combined numeric score and no safe verdict.

## Requirements

Python 3.12 is verified. Activate the virtual environment and install the
dependencies:

```powershell
python -m pip install -r requirements.txt
```

The project uses `ucimlrepo` for optional dataset download and `tldextract`
for domain grouping. No Playwright or Docker SDK is required.

## Data and training

The PhiUSIIL CSV is present locally at `data/urls.csv` and is excluded from
version control. The raw UCI export is accepted; `dataset.py` detects that
layout and converts its inverted labels. To download or place the data
yourself, follow `../docs/DATASET_SETUP.md`.

```powershell
python train.py
python train.py --csv D:\data\phiusiil.csv --seed 42
```

Training validates the dataset, removes duplicate URLs, groups by registered
domain, aborts on domain overlap, and writes `model.joblib`, `metadata.joblib`,
`metrics.csv`, and `training_run.json` to `artifacts/` (or `--output-dir`).

## Reproduced results

Local run on 2026-11-24; 235,795 rows read, 425 duplicates removed, 235,370
rows used, seed 42, test size 0.25:

| Model | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.9935840522656839 | 0.9991482442216114 | 0.9862045246102109 | 0.9926341904340635 |
| Random Forest | 0.995761789094564 | 0.9983462174531749 | 0.9919749312136961 | 0.9951503766604689 |

Exact confusion matrices and artifact hashes are in
`../docs/PHASE_1_STATUS.md`. These are dataset metrics, not a guarantee of
real-world detection.

## Run the app

```powershell
python -m streamlit run app.py
```

Streamlit prints a local address, usually `http://localhost:8501`. The
browser-inspection checkbox is default off. If enabled without a reachable
Docker worker, the model result stays and a warning is shown.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

77 tests: 8 dataset, 21 browser-adapter contract, 18 evidence, 13 assessment,
11 Streamlit, and 6 manual smoke-harness tests. All 77 pass.

## Live browser acceptance

The Phase 2 adapter's seven-case Obscura smoke test passed **7/7** under the
Medium-integrity runner on 2026-11-25, exit 0. Phase 3 changed the adapter and
added evidence/assessment layers, so this historical result does not replace a
Phase 3 live re-run. This agent session is Low integrity and its Phase 3
`BrowserSmoke` attempt was blocked before Docker ran:

```text
PASS normal page
PASS login form
PASS suspicious page
PASS meta refresh redirect
PASS missing page
PASS timeout case
PASS unavailable-worker case
Smoke test finished with 0 failure(s).
```

Historical Phase 2 report:
`../tools/devrunner/reports/20261125-024910-541-BrowserSmoke.json`. The default
image is pinned to
`h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a`.
The current Phase 3 Python suite passes 77/77 and the runner suite passes
17/17. The blocked Phase 3 attempt and exact reports are in
`../docs/PHASE_3_STATUS.md`.

The Medium runner selects the unlabeled base Python 3.12 interpreter for this
stdlib-only smoke because the project tree inherits a Low label; the venv is
still used for the app, tests, ML, pip, and training. No labels or Docker
permissions were changed. See `../docs/PHASE_2_STATUS.md` and
`../docs/OBSCURA_INSTALLATION.md`.

## Dataset and labels

Dataset: [UCI PhiUSIIL Phishing URL Dataset](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)

Project convention:

- `0` = legitimate
- `1` = phishing

The raw UCI file uses the opposite numeric convention (`1` = legitimate,
`0` = phishing). `dataset.py` converts the full raw layout explicitly. A
hand-made two-column file with numeric labels uses the project convention;
prefer the strings `legitimate` and `phishing`.

Review the dataset licence and citation requirements before redistributing
the data or reporting results.

## Project files

- `app.py` - Streamlit interface
- `features.py` - URL feature extraction
- `browser_inspector.py` - optional Docker/Obscura adapter
- `dataset.py` - dataset path resolution and validation
- `train.py` - training, evaluation, and run metadata
- `download_dataset.py` - optional dataset download and preparation
- `tests/` - dataset, adapter, and Streamlit tests
- `tests/browser_pages/` - harmless local browser fixtures
- `requirements.txt` - Python dependencies
- `artifacts/` - locally trained model and evaluation metrics

## Limitations

The app analyzes URL text by default. Browser observations are separate and
do not change the score. The container is not a VM, page JavaScript can make
network requests, and the model has false positives. HTTPS does not prove a
site is legitimate. This is a risk assessment, not a security guarantee.