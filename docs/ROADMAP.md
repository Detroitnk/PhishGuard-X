# PhishGuard X — Roadmap

## Completed Milestones
- [x] **Core ML Pipeline:** 19 lexical URL features + 14 ratio transforms, domain-disjoint 3-way `GroupShuffleSplit`, Soft-Voting RF+HGB ensemble, Platt Sigmoid calibration, SHA-256 `manifest.json` verification.
- [x] **Isolated Container Inspection:** Digest-pinned non-root Obscura Docker adapter with SSRF/DNS rebinding defenses, prototype tamper probes, and typed error classification.
- [x] **Full-Stack Web Migration:** React + TypeScript + Vite frontend, Starlette ASGI backend, Streamlit fallback, Print/PDF export, and responsive layout.
- [x] **Persistence, HITL & Security Hardening:** SQLite WAL scan history, rotatable HMAC fingerprint keys, loopback-restricted `/api/operator/*` governance, and offline promotion/rollback gates.

## Remaining Limitations & Future Enhancements
- [ ] **Real-Corpus HITL Retraining Validation:** Run full-corpus candidate retraining against operator-verified feedback once sufficient real feedback accumulates, passing all `PromotionThresholds` (`min_test_rows >= 50,000`, `domain_overlap == 0`).
- [ ] **Ensemble-Level Cross-Validation & Hyperparameter Search:** Extend `_run_dev_group_cv` in `train.py` to evaluate `VotingClassifier` directly and optionally add bounded hyperparameter tuning.
- [ ] **Expanded Browser Inspection Channels:** Upstream Obscura support for true engine-level isolated JS world (`BROWSER-01`), multi-hop redirect chain capture, and optional sandboxed screenshot/HAR telemetry.
- [ ] **Container Egress Firewall:** Add explicit outbound network egress policy beyond Docker's default bridge for production multi-tenant deployments.
