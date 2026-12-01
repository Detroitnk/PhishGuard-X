# Phase 1 Status

**Verdict: COMPLETE (2026-11-24).** The PhiUSIIL dataset was available, the
baseline was retrained locally, all four artifacts were regenerated, the
exact metrics were recorded, the app loads the new artifacts, and the full
automated suite passes. No retraining was performed during this finalization
pass; the evidence below describes the real run at 2026-11-24T12:47:10Z.

Phase 1 covers the URL machine-learning baseline. Browser inspection is
Phase 2 work and is tracked in `PHASE_2_STATUS.md`.

## Acceptance criteria

| Criterion | Status | Evidence |
| --- | --- | --- |
| Dependencies documented and compatible | Done | `requirements.txt`; Python 3.12.10; `pip check` reports no broken requirements |
| Dataset validation works | Done | 8 dataset tests pass; raw UCI layout is detected and labels converted |
| Dataset available and training succeeds | Done | 235,795 rows read, 235,370 used after 425 duplicate removals; exit code 0 |
| Baseline metrics reproduced and recorded | Done | Exact metrics and 2x2 confusion matrices below, generated from the local run |
| Artifacts verified | Done | SHA-256 hashes below; model type, 19 features, classes, and predictions checked independently |
| Streamlit prediction functionality passes tests | Done | 7 AppTest tests pass; a fresh server returned HTTP 200 for health and root |
| Documentation updated | Done | This file, READMEs, installation guide, dataset setup, and Phase 2 docs |
| Obscura feasibility documented | Done | `OBSCURA_INSTALLATION.md`, `OBSCURA_ARCHITECTURE.md`, `PHASE_2_STATUS.md` |

## Real training run

Command:

```powershell
cd phishguard-ai-main
.\.venv\Scripts\python.exe train.py
```

Recorded configuration:

| Item | Value |
| --- | --- |
| Run time (UTC) | 2026-11-24T12:47:10+00:00 |
| Dataset | PhiUSIIL Phishing URL Dataset, UCI 967 |
| Dataset SHA-256 | `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` |
| Dataset file size | 56,854,345 bytes |
| Rows read / complete | 235,795 / 235,795 |
| Duplicate URLs removed | 425 |
| Rows used | 235,370 |
| Class balance | 134,850 legitimate; 100,520 phishing |
| Train / test rows | 175,675 / 59,695 |
| Train / test domains | 131,968 / 43,990 |
| Domain overlap | 0 |
| Split | `GroupShuffleSplit`, grouped by registered domain |
| Seed / test size | 42 / 0.25 |
| Model saved | Random Forest |

The local CSV is the full raw UCI export, not a two-column rewrite.
`dataset.py` detected that layout and converted UCI labels (`1 = legitimate,
0 = phishing`) to the project convention (`0 = legitimate, 1 = phishing`).

## Exact generated metrics

Source: `phishguard-ai-main/artifacts/metrics.csv` and
`artifacts/metadata.joblib`. These are locally reproduced values; they are
not copied from the upstream README.

### Logistic Regression

| Metric | Value |
| --- | --- |
| Accuracy | `0.9935840522656839` |
| Precision | `0.9991482442216114` |
| Recall | `0.9862045246102109` |
| F1 | `0.9926341904340635` |
| Confusion matrix | `[[33505, 22], [361, 25807]]` |

### Random Forest (saved model)

| Metric | Value |
| --- | --- |
| Accuracy | `0.995761789094564` |
| Precision | `0.9983462174531749` |
| Recall | `0.9919749312136961` |
| F1 | `0.9951503766604689` |
| Confusion matrix | `[[33484, 43], [210, 25958]]` |

Confusion-matrix row order is actual legitimate, then actual phishing;
column order is predicted legitimate, then predicted phishing.

## Artifact verification

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `artifacts/model.joblib` | 21,712,569 | `486be69141db90b062830deb89aad9a95dab28f80c54d6b24d69abd809b4aa12` |
| `artifacts/metadata.joblib` | 1,499 | `27084643ec25f9c97d23f30670b94331456ccc945fcd2321a8dc33f7e26f7818` |
| `artifacts/metrics.csv` | 223 | `348ce6cdbf78925080065c442a5fb0ebe5a2228a6eb6509b9473b5e005337f6d` |
| `artifacts/training_run.json` | 2,349 | `224d8a3c883eaff63770705aef4c116384ed3162531386afd760f84f759b7797` |

The saved model is a `RandomForestClassifier` with `n_features_in_ = 19`
and classes `[0, 1]`. Its `feature_names_in_` matches the 19 names in
`features.py` exactly. The dataset SHA-256 recorded in metadata matches the
local CSV. The model loads in a fresh Python process without importing the
app.

## Prediction checks

| Input | Prediction | Phishing probability |
| --- | --- | ---: |
| `https://www.google.com` | 0 (legitimate) | 0.0031 |
| `http://192.168.10.5/secure-login/verify?acc=1` | 1 (phishing) | 1.0 |
| `https://paypal-login.secure-update.xyz/signin` | 1 (phishing) | 1.0 |
| `https://github.com/features/actions` | 1 (phishing) | 1.0 |

The last row is a real false positive and is retained as evidence of a
limitation. A high score is not a security verdict.

## Verification evidence

| Check | Result |
| --- | --- |
| `python -m unittest discover -s tests -v` | 26 tests, all pass, exit code 0 |
| `python -m pip check` | No broken requirements |
| Fresh Streamlit server, port 8501 | Health endpoint HTTP 200 (`ok`); root HTTP 200 (7,863 bytes); process stopped after the check; port closed |
| AppTest | 7 tests: load, legitimate, phishing, invalid URL, missing model, browser-worker failure, successful browser observation |
| Dataset test | 8 tests, including raw UCI label conversion and path precedence |
| Browser adapter contract | 11 tests, no live browser claimed |

The test runner prints a Windows tempfile cleanup traceback after `OK` in
this sandbox. It occurs during interpreter shutdown with `WinError 5` on a
temporary directory and does not change the exit code or test result.

## Streamlit and restart

The old server on port 8501 was no longer listening when finalization began.
A fresh server was started from `phishguard-ai-main/`, served the newly
trained artifacts, answered `/_stcore/health` with HTTP 200, and was stopped
after the check. No stale process is left listening on port 8501.

## Blocker resolution

The earlier Phase 1 blockers are resolved:

1. The PhiUSIIL dataset is present at `phishguard-ai-main/data/urls.csv` with
   the recorded hash. It remains excluded from version control.
2. Training completed and regenerated all four artifacts.
3. The old Streamlit process that cached upstream artifacts is gone; a fresh
   server loads the local model.

Phase 1 has no remaining blocker. Phase 2 was subsequently completed with
7/7 live browser cases; that does not reopen Phase 1.

## Exact next steps

1. Preserve the dataset and artifact hashes above with any future result.
2. Do not retrain unless the dataset, features, split, or seed changes; if
   any changes, report new metrics rather than reusing these.
3. See `PHASE_2_STATUS.md` for the completed browser-inspection acceptance
   evidence and residual security limits.