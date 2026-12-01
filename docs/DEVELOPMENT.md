# PhishGuard X — Developer & Verification Guide

## 1. Development Environment Setup

Ensure Python 3.11 is available. The repository uses a unified virtual environment in `phishguard-ai-main/.venv/`.

To verify package imports:
```powershell
.\phishguard-ai-main\.venv\Scripts\python.exe -c "import streamlit, sklearn, joblib, pandas; print('Environment OK')"
```

---

## 2. Running Verification Test Suites

### 2.1 Complete Unit Test Discovery
Run all 144 Python unit tests across `tests/`:
```powershell
py -3.11 -c "
import sys, unittest
sys.path.insert(0, r'phishguard-ai-main')
sys.path.insert(0, r'phishguard-ai-main\tests')
sys.path.append(r'phishguard-ai-main\.venv\Lib\site-packages')
loader = unittest.TestLoader()
suite = loader.discover(r'phishguard-ai-main\tests', pattern='test_*.py')
runner = unittest.TextTestRunner(verbosity=1)
result = runner.run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
"
```

### 2.2 DevRunner Integration Tests
Run the 17 PowerShell integration tests enforcing execution boundaries and container security:
```powershell
powershell -ExecutionPolicy Bypass -File "tools\devrunner\tests\Test-DevRunner.ps1"
```

---

## 3. Retraining the ML Model
To retrain the Random Forest model and regenerate calibrated probability mappings:
```powershell
cd phishguard-ai-main
py -3.11 train.py --data-path data/urls.csv --output-dir artifacts
py -3.11 generate_manifest.py --artifacts-dir artifacts
```

---

## 4. Documentation Index
- [System Architecture](ARCHITECTURE.md)
- [Security Hardening & Boundaries](SECURITY.md)
- [Model Evaluation & Metrics](MODEL_EVALUATION.md)
- [Dataset Setup & Provenance](DATASET.md)
- [Historical Phase Reports](history/)
