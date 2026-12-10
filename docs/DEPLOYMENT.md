# SecureSphere Local Startup and Deployment Guide

## 1. Prerequisites

- Python 3.13+
- Node.js 20+ & npm
- Docker Desktop (for PostgreSQL 16, Redis 7, MongoDB 7, and containerized runtime)

## 2. Containerized Stack (`docker compose`)

```powershell
docker compose up -d --build
```

Services started by [docker-compose.yml](../docker-compose.yml):
- `postgres`: PostgreSQL 16 on port `5432`
- `redis`: Redis 7 on port `6379`
- `mongodb`: MongoDB 7 on port `27017`
- `backend`: FastAPI API server on port `8000`
- `celery-worker`: Celery background worker (`app.workers.celery_app`)
- `frontend`: Nginx-served Vite production bundle

Run database migrations inside the backend environment:

```powershell
Push-Location backend
..\.venv\Scripts\alembic.exe upgrade head
..\.venv\Scripts\python.exe -m app.cli.seed_lab_data
Pop-Location
```

## 3. Local Development Mode (Without Containers)

**Backend:**
```powershell
.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

**Frontend:**
```powershell
Push-Location frontend
npm.cmd run dev
Pop-Location
```

## 4. Verification & Test Suites

```powershell
# Backend lint, SAST, and automated test suite
.venv\Scripts\ruff.exe check backend/app backend/tests
.venv\Scripts\bandit.exe -r backend/app -ll -q
.venv\Scripts\python.exe -m pytest backend/tests -v

# Frontend typecheck, Vitest suite, and production bundle
Push-Location frontend
npx.cmd tsc --noEmit
npm.cmd run test -- --run
npm.cmd run build
Pop-Location

# First-party LOC verification (excluding deps, caches, lockfiles)
python scripts/count_loc.py
```
