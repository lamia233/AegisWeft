# Local setup (Windows)

Prerequisites: Python 3.12+ (tested 3.14), Node 20+ (tested 24), npm.

```powershell
cd "C:\Users\smart view\OneDrive\Desktop\AegisWeft"
.\scripts\setup.ps1          # venv, pip install, .env, migrations, npm install
.\scripts\start.ps1          # API on 127.0.0.1:8000, UI on 127.0.0.1:5173
.\scripts\test.ps1           # ruff, pytest, typecheck, vitest, build  (add -E2E for Playwright)
```
If script execution is blocked: `Set-ExecutionPolicy -Scope Process Bypass`.

Manual equivalents:
```powershell
python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python -m alembic upgrade head
.\.venv\Scripts\python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
cd frontend; npm install; npm run dev
```
Open http://127.0.0.1:5173, create the first admin, optionally click **Load synthetic demo data**.
Data lives in `var/` (SQLite DB, dev secret key, models). Delete `var/` to reset.
