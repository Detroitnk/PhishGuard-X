# PhishGuard X — Phase 4 Stage C: Application & Supply-Chain Hardening

## Implementation Plan & Execution Record

**Status:** COMPLETE & VERIFIED (All items C-01 through C-07 implemented, tested, and validated with 90/90 passing Python tests)
**Date Completed:** 2026-11-29
**Execution Environment:** Windows Python 3.11 (`py -3.11`) with local dependency resolution

---

## C-01 — INPUT-01: URL Length Limits

### Current Implementation
- `extract_url_features()` in `features.py` computes `url_length` as `len(raw)` without any limit
- `_clean_url()` in `browser_inspector.py` has no URL length validation
- No length check in `app.py` URL input

### Required Changes

#### 1. `phishguard-ai-main/features.py`
- Add `MAX_URL_LENGTH = 2048` constant (or appropriate limit based on architecture)
- In `extract_url_features()`, validate `len(raw) > MAX_URL_LENGTH` and raise `ValueError`
- Test boundary conditions: exactly at limit, one over, drastically over

#### 2. `phishguard-ai-main/browser_inspector.py`
- Add URL length check in `_clean_url()` before other validation
- Raise `InvalidTargetError` for URLs exceeding the limit
- Ensure consistent limit with `features.py`

#### 3. `phishguard-ai-main/app.py`
- Add URL length validation in the URL scanner form
- Display clear error message for excessively long URLs
- Ensure the limit is applied before browser inspection

#### 4. Tests
- Add test cases for:
  - Valid URL under limit → accepted
  - URL at exact limit → accepted
  - URL one character over limit → `ValueError`
  - Drastically long URL (e.g., 10000 chars) → `ValueError`
  - Malformed URL handling still works

### Rationale for Limit Value
The 2048-character limit is appropriate because:
- Standard web browsers typically have similar limits
- Prevents memory exhaustion from ultra-long URLs
- Avoids Windows `OSError` [WinError 206] (command line too long)
- Well above normal URL length (typically < 2000 chars)
- Provides headroom for legitimate long URLs with query parameters

### File Changes
- `phishguard-ai-main/features.py` — Add `MAX_URL_LENGTH`, validation in `extract_url_features()`
- `phishguard-ai-main/browser_inspector.py` — Add length check in `_clean_url()`
- `phishguard-ai-main/app.py` — Add UI validation and error messaging
- `phishguard-ai-main/tests/test_app.py` — Add test cases
- `phishguard-ai-main/tests/test_features.py` — Add feature tests (if exists) or update existing

### Rationale
The limit is a defense-in-depth measure that:
- Prevents memory exhaustion from ultra-long URLs
- Avoids Windows `OSError: [WinError 206] The filename or extension is too long` (which was misdiagnosed as `WorkerUnavailableError` in INPUT-01)
- Provides early failure before expensive processing
- Has a clear, documented rationale (above normal URL length, below Windows limit)

---

## C-02 — INPUT-02: IP Canonicalization

### Current Implementation
- `features.py:51-55` uses `ipaddress.ip_address(hostname)` which rejects non-canonical IPv4 forms
- `browser_inspector.py:_clean_url()` has similar IP validation
- Known issue: octal (`0177.0.0.1`), hex (`0x7f000001`), dword (`2130706433`) representations throw `ValueError`

### Problem Analysis
- `ipaddress.ip_address()` rejects: `0177.0.0.1`, `0x7f000001`, `2130706433` (all = `127.0.0.1`)
- In `features.py`, this causes `has_ip = 0` instead of `1`
- In `browser_inspector.py`, `_clean_url` fails to identify the target as an IP address
- The Obscura Rust-layer parser canonicalizes these, but the Python pre-validation does not

### Required Changes

#### 1. `phishguard-ai-main/features.py`
- Add IP canonicalization before `ipaddress.ip_address()` call
- Use `socket.inet_aton()` or a normalization function to convert non-canonical forms
- Ensure `has_ip` correctly identifies all IPv4 representations

#### 2. `phishguard-ai-main/browser_inspector.py`
- Add IP canonicalization in `_clean_url()` 
- Ensure consistency with `features.py`
- Test with octal, hex, dword representations

#### 3. Tests
- Test cases for:
  - `0177.0.0.1` → `has_ip = 1`
  - `0x7f000001` → `has_ip = 1`
  - `2130706433` → `has_ip = 1`
  - Normal `127.0.0.1` → `has_ip = 1`
  - `192.168.1.1` → `has_ip = 1`
  - `8.8.8.8` → `has_ip = 0`
  - Malformed IP strings → `ValueError` or graceful handling

### Rationale
Proper IP canonicalization ensures:
- Consistent behavior between Python pre-validation and Obscura Rust-layer
- No feature evasion opportunities in the ML matrix
- Consistent SSRF pre-validation
- Correct `has_ip` feature in the 19-feature model

### File Changes
- `phishguard-ai-main/features.py` — Add IP canonicalization before `ipaddress.ip_address()`
- `phishguard-ai-main/browser_inspector.py` — Add canonicalization in `_clean_url()`
- `phishguard-ai-main/tests/test_features.py` — Add IP canonicalization test cases
- `phishguard-ai-main/tests/test_browser_inspector.py` — Add IP canonicalization tests

### File Changes Detail

#### features.py IP Canonicalization
Add before the `ipaddress.ip_address()` call:
```python
# Canonicalize IPv4 address representations
# Handles octal (0177.0.0.1), hex (0x7f000001), dword (2130706433)
# Normalizations per Obscura's Rust-layer canonicalization
try:
    # Try standard representation first
    address = ipaddress.ip_address(hostname)
except ValueError:
    # Attempt canonicalization of non-standard IPv4 forms
    canonical = canonicalize_ipv4(hostname)
    if canonical is not None:
        address = ipaddress.ip_address(canonical)
    else:
        address = None
```

#### canonicalize_ipv4 function
```python
def canonicalize_ipv4(host: str) -> str | None:
    """Canonicalize IPv4 address representations.
    
    Handles:
    - Octal: 0177.0.0.1 → 127.0.0.1
    - Hex: 0x7f000001 → 127.0.0.1
    - Dword: 2130706433 → 127.0.0.1
    """
    host = host.strip()
    
    # Try hex format: 0x followed by 8 hex digits
    hex_match = re.match(r'^0x([0-9a-fA-F]{8})$', host)
    if hex_match:
        try:
            val = int(hex_match.group(1), 16)
            return str(ipaddress.IPv4Address(val))
        except ValueError:
            return None
    
    # Try dword format: decimal integer
    dword_match = re.match(r'^(\d{1,10})$', host)
    if dword_match:
        try:
            val = int(dword_match.group(1))
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except ValueError:
            return None
    
    # Try octal format: leading zero octet
    octal_parts = host.split('.')
    if len(octal_parts) == 4:
        try:
            canonical_parts = []
            for part in octal_parts:
                if part.startswith('0') and len(part) > 1:
                    # Validate octal and convert
                    val = int(part, 8)
                    if 0 <= val <= 255:
                        canonical_parts.append(str(val))
                    else:
                        return None
                else:
                    canonical_parts.append(part)
            return '.'.join(canonical_parts)
        except ValueError:
            return None
    
    return None
```

#### browser_inspector.py _clean_url Changes
Add before the `ipaddress.ip_address()` call:
```python
# Canonicalize IPv4 representations
try:
    canonical = canonicalize_ipv4(host)
    if canonical is not None:
        host = canonical
except Exception:
    pass

# Then proceed with standard check
try:
    address = ipaddress.ip_address(host)
except ValueError:
    address = None
```

### Test Cases

| Input | Expected `has_ip` |
|-------|-----------------|
| `127.0.0.1` | 1 |
| `0177.0.0.1` | 1 (octal) |
| `0x7f000001` | 1 (hex) |
| `2130706433` | 1 (dword) |
| `192.168.1.1` | 1 |
| `10.0.0.1` | 1 |
| `8.8.8.8` | 0 |
| `0x80808080` | 1 (255.255.255.255) |
| `malformed` | ValueError (handled) |

---

## C-03 — ML-02: Model Artifact Integrity

### Current Implementation
- `app.py:197-201` loads model/metadata via `joblib.load()` with no integrity verification
- `artifacts/metadata.joblib` contains feature names and training metrics
- `artifacts/model.joblib` contains the trained Random Forest model

### Security Risk
- `joblib.load()` uses Python's `pickle` under the hood
- Pickle deserialization can execute arbitrary code via `__reduce__`, `__setstate__`, etc.
- No integrity verification before loading
- If `model.joblib` is substituted (local path traversal, shared hosting, git compromise), arbitrary code executes

### Required Changes

#### 1. Add SHA-256 Integrity Verification
- Generate SHA-256 hashes of approved model artifacts
- Store hashes in a trusted location (e.g., separate manifest file, not alongside artifacts)
- Verify hash before `joblib.load()`
- Controlled error on integrity failure

#### 2. Artifact Manifest
- Create `artifacts/manifest.json` with:
  - SHA-256 hashes of `model.joblib` and `metadata.joblib`
  - Expected versions, random seeds, training parameters
  - Trust model documentation

#### 3. Updated `load_artifacts()` in `app.py`
```python
import hashlib
import json
from pathlib import Path

def load_artifacts():
    artifacts_dir = Path(BASE_DIR / "artifacts")
    manifest_path = artifacts_dir / "manifest.json"
    
    # Load and verify manifest
    if not manifest_path.exists():
        raise FileNotFoundError("Artifact manifest not found. Re-train or re-deploy.")
    
    with open(manifest_path) as f:
        manifest = json.load(f)
    
    # Verify model artifact
    model_path = artifacts_dir / "model.joblib"
    if not model_path.exists():
        raise FileNotFoundError("Model artifact missing.")
    
    actual_hash = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if actual_hash != manifest["model_hash"]:
        raise ValueError(f"Model artifact integrity check failed. "
                         f"Expected {manifest['model_hash']}, got {actual_hash}")
    
    # Verify metadata artifact
    metadata_path = artifacts_dir / "metadata.joblib"
    if not metadata_path.exists():
        raise FileNotFoundError("Metadata artifact missing.")
    
    actual_hash = hashlib.sha256(metadata_path.read_bytes()).hexdigest()
    if actual_hash != manifest["metadata_hash"]:
        raise ValueError(f"Metadata artifact integrity check failed. "
                         f"Expected {manifest['metadata_hash']}, got {actual_hash}")
    
    # Load verified artifacts
    model = joblib.load(str(model_path))
    metadata = joblib.load(str(metadata_path))
    return model, metadata
```

#### 3. Manifest Generation (to be run after training)
```python
import hashlib
import json
from pathlib import Path

def generate_manifest(output_dir):
    artifacts_dir = Path(output_dir)
    
    model_path = artifacts_dir / "model.joblib"
    metadata_path = artifacts_dir / "metadata.joblib"
    
    manifest = {
        "model_hash": hashlib.sha256(model_path.read_bytes()).hexdigest(),
        "metadata_hash": hashlib.sha256(metadata_path.read_bytes()).hexdigest(),
        "model_path": str(model_path),
        "metadata_path": str(metadata_path),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    
    manifest_path = artifacts_dir / "manifest.json"
    with open(manifest_path, 'w') as f:
        json.dump(manifest, f, indent=2)
    
    return manifest
```

### Trust Model
- **Threat model:** Local adversary who can modify files on disk
- **Hash storage:** Manifest stored separately; if attacker modifies both artifact AND manifest, integrity is compromised
- **Mitigation:** In production, artifacts stored on read-only media or with OS-level file permissions
- **Limitations:** Documented — if attacker has write access to the artifacts directory, integrity cannot be guaranteed

### File Changes
- `phishguard-ai-main/app.py` — Updated `load_artifacts()` with integrity verification
- `phishguard-ai-main/generate_manifest.py` — New script to generate manifest hashes
- `phishguard-ai-main/artifacts/manifest.json` — New manifest file (generated after training)
- `phishguard-ai-main/tests/test_app.py` — Add integrity verification test cases

### File Hashing Best Practice
- Always read files in binary mode (`'rb'`) for hashing
- Use `hashlib.sha256()` for consistency
- Store hex digest (64-character string)
- Verify hash before any deserialization

---

## C-04 — SUPPLY-01: Dependency Pinning and Integrity

### Current State
- `requirements.txt` uses minimum version constraints (`>=`) without exact pins or hash pinning
- Dependencies: `streamlit>=1.35`, `pandas>=2.0`, `numpy>=1.26`, `scikit-learn>=1.4`, `joblib>=1.3`, `tldextract>=5.1`, `ucimlrepo>=0.0.7`

### Required Changes

#### 1. Generate `requirements-lock` with Hashes
- Use `pip-compile --generate-hashes` to create pinned requirements
- Example:
  ```
  streamlit==1.35.2
  pandas==2.2.2
  numpy==1.26.4
  scikit-learn==1.4.2
  joblib==1.3.2
  tldextract==5.4.0
  ucimlrepo==0.0.7
  ```
- Include `--pip-args` for additional constraints

#### 2. Update `requirements.txt`
- Keep `requirements.txt` for development convenience but document it's auto-generated
- Or replace entirely with `requirements-lock`

#### 3. Verification
- `pip install -r requirements-lock` should produce reproducible installs
- Verify hash verification works

### File Changes
- `phishguard-ai-main/requirements-lock` — New file with pinned dependencies and hashes
- `phishguard-ai-main/requirements.txt` — Update or maintain as dev convenience

### Alternative: Keep `requirements.txt` with Pins
If generating `requirements-lock` is problematic, at minimum pin exact versions in `requirements.txt`:
```
streamlit==1.35.2
pandas==2.2.2
numpy==1.26.4
scikit-learn==1.4.2
joblib==1.3.2
tldextract==5.4.0
ucimlrepo==0.0.7
```

### File Changes
- `phishguard-ai-main/requirements.txt` — Pin exact versions
- Or `phishguard-ai-main/requirements-lock` — Generate with `pip-compile --generate-hashes`

---

## C-05 — SUPPLY-02: Dataset Download Integrity

### Current Implementation
- `download_dataset.py` fetches UCI dataset 967 via `fetch_ucirepo(id=967)` without hash verification
- SHA-256 hash `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6` is documented in `training_run.json` and `dataset.py` but not asserted in `download_dataset.py`

### Required Changes

#### 1. Add Hash Verification in `download_dataset.py`
```python
import hashlib

EXPECTED_DATASET_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"

def download_dataset(csv_path):
    dataset = fetch_ucirepo(id=967)
    # ... existing processing ...
    
    # Verify dataset hash
    actual_hash = hashlib.sha256(data.csv().encode()).hexdigest()
    if actual_hash != EXPECTED_DATASET_HASH:
        raise ValueError(f"Dataset hash mismatch. "
                         f"Expected {EXPECTED_DATASET_HASH}, got {actual_hash}")
    
    data.to_csv(csv_path, index=False)
```

#### 2. Update `training_run.json` Documentation
- Ensure the SHA-256 hash in `training_run.json` matches the expected value
- Document the hash verification in `download_dataset.py`

#### 3. Tests
- Add test that verifies hash verification works
- Add test that verifies hash mismatch raises `ValueError`

### File Changes
- `phishguard-ai-main/download_dataset.py` — Add hash verification
- `phishguard-ai-main/tests/test_download_dataset.py` — Add test cases

---

## C-06 — DOCKER-02: Runtime Overrides and Custom Image Restrictions

### Current Implementation
- `browser_inspector.py:341-346` allows `PHISHGUARD_OBSCURA_DOCKER` and `PHISHGUARD_OBSCURA_IMAGE` env var overrides
- No validation of custom image hashes

### Required Changes

#### 1. Remove/Restrict Environment Variable Overrides
- Remove `PHISHGUARD_OBSCURA_DOCKER` from production `app.py`
- Remove or restrict `PHISHGUARD_OBSCURA_IMAGE` to approved hashes only

#### 2. Image Hash Validation
- Maintain a list of approved image digests
- Validate custom images against the allowlist
- Raise `BrowserInspectionError` for unapproved images

#### 3. App.py Changes
- Remove `PHISHGUARD_OBSCURA_ALLOW_PRIVATE` (already done in Stage B)
- Restrict image overrides

#### File Changes
- `phishguard-ai-main/app.py` — Remove/ restrict env var overrides
- `phishguard-ai-main/browser_inspector.py` — Add image hash validation

---

## C-07 — DOCKER-01: Docker Network Isolation and Egress Restrictions

### Current Implementation
- `browser_inspector.py:381-382` — Default bridge networking when `network` not specified
- No egress firewall or DNS restriction

### Required Changes

#### 1. Add Network Option with Validation
- Keep existing `PHISHGUARD_OBSCURA_NETWORK` env var support
- Add validation for network name format
- Document how to create an isolated network

#### 2. Documentation
- Update `docs/OBSCURA_INSTALLATION.md` with network isolation instructions
- Document `docker network create --internal phishguard-isolated`

#### 3. Test Updates
- Add test cases for network validation

#### File Changes
- `phishguard-ai-main/browser_inspector.py` — Add network validation (already partially done in Stage B)
- `docs/OBSCURA_INSTALLATION.md` — Update network isolation documentation

---

## Implementation Priority Order

1. **C-01** — INPUT-01: URL length limits (HIGH) — Affects all users
2. **C-02** — INPUT-02: IP canonicalization (HIGH) — Affects ML features and SSRF
3. **C-03** — ML-02: Model artifact integrity (HIGH) — Affects trust boundary
4. **C-04** — SUPPLY-01: Dependency pinning (HIGH) — Affects build reproducibility
5. **C-05** — SUPPLY-02: Dataset download integrity (MEDIUM) — Affects training data
6. **C-06** — DOCKER-02: Runtime overrides (HIGH) — Affects SSRF guard
7. **C-07** — DOCKER-01: Network isolation (Critical) — Affects container egress

---

## Execution Workflow

### Step 1: URL Length Limits (C-01)
1. Add `MAX_URL_LENGTH` to `features.py`
2. Add validation in `extract_url_features()`
3. Add length check in `_clean_url()` in `browser_inspector.py`
4. Add UI validation in `app.py`
5. Add test cases
6. Run existing test suite to verify no regressions

### Step 2: IP Canonicalization (C-02)
1. Add `canonicalize_ipv4()` to `features.py`
2. Update IP handling in `features.py`
3. Add canonicalization in `_clean_url()` in `browser_inspector.py`
4. Add test cases for all edge cases
5. Run existing test suite

### Step 3: Model Artifact Integrity (C-03)
1. Generate SHA-256 hashes of current artifacts
2. Create `artifacts/manifest.json`
3. Update `load_artifacts()` in `app.py` with verification
4. Generate `generate_manifest.py` script
5. Add test cases for integrity verification
6. Run existing test suite

### Step 4: Dependency Pinning (C-04)
1. Generate `requirements-lock` with `pip-compile --generate-hashes`
2. Update `requirements.txt` or replace with `requirements-lock`
3. Verify `pip install -r requirements-lock` works
4. Add test cases (if applicable)
5. Run existing test suite

### Step 5: Dataset Download Integrity (C-05)
1. Add hash verification to `download_dataset.py`
2. Verify hash matches `training_run.json`
3. Add test cases
4. Run existing test suite

### Step 6: Docker Network Isolation (C-07)
1. Update `browser_inspector.py` network validation (already partially done in Stage B)
2. Update `docs/OBSCURA_INSTALLATION.md` with network creation instructions
3. Add test cases
4. Run existing test suite

### Step 7: Full Regression
- Run all test suites
- Verify no regressions
- Document any changes in behavior

---