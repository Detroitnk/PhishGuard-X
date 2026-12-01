# PhishGuard X — Dataset Documentation

## 1. Primary Training Dataset
The primary dataset used by PhishGuard X is the **PhiUSIIL Phishing URL Dataset** (UCI Machine Learning Repository, ID 967).

- **Location:** `phishguard-ai-main/data/urls.csv`
- **Total Samples:** 235,795 raw rows $\to$ 235,370 usable rows after deduplication.
- **Class Balance:**
  - Legitimate URLs: 134,850 (57.3%)
  - Phishing URLs: 100,520 (42.7%)
- **Cryptographic Hash (SHA-256):**  
  `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`

---

## 2. Dataset Schema & Label Conventions

| Column Name | Data Type | Description |
| :--- | :--- | :--- |
| `URL` | string | Full normalized URL string |
| `label` | integer | Target indicator: `0 = legitimate`, `1 = phishing` |

> [!NOTE]
> The raw UCI 967 dataset uses inverted labeling (`1 = legitimate`, `0 = phishing`). During ingestion via `download_dataset.py`, labels are converted to the standard binary convention (`0 = legitimate`, `1 = phishing`).

---

## 3. Secondary & Candidate Datasets
- **External Kaggle URL Dataset:** Located at `phishguard-ai-main/data/phishing_site_urls.csv` (31.5MB). Contains historical phishing and benign URLs across diverse TLDs.

---

## 4. Dataset Operations
- To download and verify the canonical UCI dataset:
  ```powershell
  py -3.11 phishguard-ai-main/download_dataset.py --output phishguard-ai-main/data/urls.csv
  ```
- Detailed setup instructions are available in [DATASET_SETUP.md](DATASET_SETUP.md).
