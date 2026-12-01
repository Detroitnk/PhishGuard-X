# PhishGuard X — User Guide

## 1. Starting the Application (Non-Administrator Windows User)

### Primary Full-Stack Web App (Recommended)

1. **Start the Python ASGI API (`http://127.0.0.1:8000`):**
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_api.ps1
   ```
2. **Start the React Web Interface (`http://127.0.0.1:5173`):**
   ```powershell
   npm --prefix .\frontend run dev
   ```
3. Open `http://127.0.0.1:5173` in your browser.

### Legacy Streamlit Fallback (`http://127.0.0.1:8501`)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\phishguard-ai-main\start_phishguard.ps1
```

---

## 2. Interface Walkthrough

The React application provides five views:

1. **Scanner:** Submit a URL (`https://...` or bare hostname like `example.com`), optionally toggle **Deep Inspection (ML + Obscura)**, monitor live pipeline stages, and review the full security report and Advanced Insights.
2. **History:** Persistent SQLite redacted scan log grouping repeated canonical URLs while preserving individual `scan_id`s, timestamps, search/mode/verdict/time filters, and sanitized JSON export.
3. **Detection Engine:** Read-only ML evaluation dashboard displaying held-out metrics, confusion matrices, Platt calibration reliability bins, global feature importances, and human-in-the-loop governance status (`Auto-Retraining: Disabled`).
4. **Security Center:** Live Obscura/Docker worker readiness diagnostics, process integrity level, and implemented SSRF/container isolation controls.
5. **About & Docs:** Methodology overview, phishing indicator education, and coverage boundaries.

---

## 3. Step-by-Step Scanning & Duplicate Handling

1. Enter a target HTTP/HTTPS URL (schemeless hostnames normalize automatically to `https://`). Non-HTTP schemes (`javascript:`, `ftp://`, `file://`, etc.) are rejected cleanly.
2. Choose **Standard (Static ML)** or **Deep Inspection (ML + Obscura)**.
3. If the canonical URL was scanned previously, the UI displays a **Previously scanned URL** banner showing the prior verdict and age (`View Previous Report` or `Scan Again`).
4. On completion, inspect:
   - **Verdict Banner & Confidence:** Categorical assessment (`ELEVATED RISK`, `REVIEW RECOMMENDED`, `LOW OBSERVED RISK`, `NOT FULLY ASSESSED`, or `INCONCLUSIVE`).
   - **Inspection Coverage Matrix:** Transparently shows which channels were observed vs. unavailable (`top_level_dom` vs. uncollected `network`, `console`, `screenshot`, `iframe_contents`, `redirect_chain`, `form_submission`).
   - **Advanced Insights:** Signal breakdown, 19 lexical feature measurements, redirect summary, and non-clickable plain-text IOCs.
   - **Exports:** Export sanitized Markdown, sanitized JSON, or use **Print / Save as PDF** (`@media print`).

---

## 4. Interpreting Results & Feedback

- **Phishing Probability (`0–100%`):** Calibrated Platt probability from the Soft-Voting RF+HGB ensemble over 33 lexical features (`>= 50%` predicts phishing; `30%–49%` triggers borderline review).
- **Non-Safety Guarantee:** Even `LOW OBSERVED RISK` explicitly notes that passive URL/top-level DOM checks are non-exhaustive and **never** guarantee a website is safe.
- **User Feedback:** Analysts can submit feedback (`legitimate`, `suspicious`, `unsure` + category) at the bottom of a report. Feedback is sanitized, rate-limited, stored in `data/feedback.jsonl` with `pending_validation`, and **never** automatically retrains or modifies production weights.
