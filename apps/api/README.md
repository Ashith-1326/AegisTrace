# AegisTrace API

FastAPI + async SQLAlchemy 2 + Pydantic v2. See `../../README.md`,
`../../docs/API.md`, `../../SECURITY.md`.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/uvicorn app.main:app --port 8000   # SQLite + sandbox seed by default
.venv/bin/python -m pytest tests -q
.venv/bin/python scripts/e2e_smoke.py
alembic upgrade head                        # production schema (Postgres/Neon)
```
