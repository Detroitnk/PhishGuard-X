# Contributing to PhishGuard X

## Development Setup

1. Follow [INSTALLATION.md](INSTALLATION.md) to set up `phishguard-ai-main/.venv` and `frontend/node_modules`.
2. Never commit datasets (`data/*.csv`), feedback logs (`data/*.jsonl`), SQLite databases (`*.sqlite3*`), `.fingerprint.key`, `.env`, `node_modules/`, or `artifacts_versions/`.
3. Keep `obscura-main/` and `phishguard-ai-main/artifacts/` untouched unless explicitly working on an ML retraining or container update task.

## Coding Conventions

- **Python (`phishguard-ai-main/`):** Type hints (`from __future__ import annotations`), `dataclasses` for immutable contracts, strict URL/path sanitization (`sanitize_url`, `sanitize_text`), and stdlib/pinned-lockfile dependencies only (`requirements.lock`).
- **Frontend (`frontend/`):** React 19 functional components, strict TypeScript (`tsc --noEmit`), Tailwind CSS v4 light palette, and escaped text rendering (`<code>` / `<pre>`) for untrusted target DOM/IOC data—never use `dangerouslySetInnerHTML` or clickable external target links.
- **Security Invariants:** Never pass `allow_private=True` from API/UI handlers, never expose operator tokens in `frontend/`, and never allow unvalidated feedback to modify `artifacts/` automatically.

## Pull Request Checklist

- [ ] `unittest discover -s tests -p "test_*.py" -v` passes with 0 failures.
- [ ] `npm --prefix frontend run typecheck`, `npm --prefix frontend test`, and `npm --prefix frontend run build` pass.
- [ ] `Test-DevRunner.ps1` passes (`17/17`).
- [ ] Documentation (`README.md`, `docs/`) updated for any new API, config, or workflow change.
