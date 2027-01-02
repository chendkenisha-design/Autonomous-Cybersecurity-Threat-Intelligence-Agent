# Autonomous Cybersecurity Threat Intelligence & Incident Response Agent

An industry-grade, defensive AI Security Operations Center (SOC) platform built with **FastAPI, LangGraph, LangChain, Gemini / Ollama, Scikit-learn, XGBoost, ChromaDB, Sentence Transformers, PostgreSQL, MLflow, DVC, RAGAS, React, Tailwind CSS, Prometheus, Grafana, Docker, and GitHub Actions**.

> **Defensive Security Guarantee:** All uploaded logs and retrieved RAG chunks are treated as untrusted data with prompt-injection scanning. The LLM cannot execute shell commands, and all containment actions are lab-safe simulations requiring explicit `lead` or `admin` human approval.

---

## Key Features

- **6 Autonomous LangGraph AI Agents:**
  1. **Security Monitoring Agent:** Normalizes logs, extracts IOCs, scans for prompt injection.
  2. **ML Threat Detection Agent:** Runs Random Forest, XGBoost, soft-voting Ensemble, and Isolation Forest with local feature explanations.
  3. **Threat Investigation Agent:** Correlates related events in a 30-minute window and identifies attack patterns.
  4. **RAG Threat Intelligence Agent:** Hybrid Vector (ChromaDB) + BM25 (RRF) search over MITRE ATT&CK, NIST, CISA, and SOC playbooks with strict citation verification.
  5. **Risk Assessment Agent:** Explainable 0–100 risk scoring (`Low`, `Medium`, `High`, `Critical`).
  6. **Incident Response & Reporting Agent:** Generates Markdown incident reports, queues allowlisted simulated actions, enforces HITL approval, and writes immutable audit logs.
- **7-Page Dark-Theme SOC Dashboard:** Overview, Threat Detection, AI Investigation, Threat Intelligence, Risk Assessment, Incident Response (Approvals + Audit Log), and MLOps & LLMOps.

---

## Quick Start (Local Windows 11 Development)

### 1. Backend Setup
```powershell
cd autonomous-soc-agent
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt

Copy-Item .env.example .env
# Edit .env: set JWT_SECRET_KEY, SEED_ADMIN_PASSWORD, and optionally GEMINI_API_KEY
# For SQLite dev without local Postgres: DATABASE_URL=sqlite:///./soc_agent_dev.db

python scripts/init_db.py
python scripts/ingest_knowledge_base.py
```

### 2. Train ML Models
**Smoke test (synthetic data):**
```powershell
python scripts/generate_sample_logs.py
cd backend
python -m app.ml.train --data-dir ../data/sample_logs --version-tag smoke-test-v1 --n-estimators 50
python -m app.ml.validate_model
python -m app.rag.evaluate_rag --skip-ragas
cd ..
```

**Full CIC-IDS2017 benchmark:** Place the official `*.pcap_ISCX.csv` files in `data/raw/cicids2017/` and run:
```powershell
cd backend
python -m app.ml.train --data-dir ../data/raw/cicids2017 --mode multiclass --max-rows 200000 --n-estimators 200
```

### 3. Run Backend & Frontend
```powershell
# Terminal 1 (Backend)
cd autonomous-soc-agent\backend
uvicorn app.main:app --reload --port 8000

# Terminal 2 (Frontend)
cd autonomous-soc-agent\frontend
npm install
npm run dev
```
Open **`http://localhost:5173`** (Swagger API docs at `http://127.0.0.1:8000/docs`).

---

## Docker Compose Deployment (PostgreSQL + MLflow + Prometheus + Grafana)

```powershell
docker compose up --build -d
docker compose exec backend python /app/scripts/init_db.py
```
- **Frontend:** `http://localhost:3000`
- **Backend Docs:** `http://localhost:8000/docs`
- **MLflow UI:** `http://localhost:5000`
- **Prometheus:** `http://localhost:9090`
- **Grafana:** `http://localhost:3001` (`admin` / `soc_grafana_admin`)

---

## Testing & Quality Checks

```powershell
cd autonomous-soc-agent\backend
pytest
ruff check app tests
```

## Documentation
- [System Architecture, DFD, Use Case, UML, Sequence & ER Diagrams](docs/diagrams.md)
- [Final-Year Engineering Project Report Documentation](docs/project_report.md)
