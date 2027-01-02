# Final-Year Engineering Project Report Documentation

**Title:** Autonomous Cybersecurity Threat Intelligence and Incident Response Agent Using LLMs, Multi-Agent AI, RAG, Machine Learning, MLOps and LLMOps

---

## 1. Problem Statement

Modern Security Operations Centers (SOCs) face overwhelming alert volumes, high false-positive rates from static signature rules, fragmented threat intelligence across MITRE ATT&CK, NIST, and CISA advisories, and slow manual triage workflows. Tier-1 analysts spend excessive time correlating network flows, looking up attack techniques, estimating incident severity, and writing incident reports—increasing Mean Time to Detect (MTTD) and Mean Time to Respond (MTTR). Conversely, naive "autonomous LLM" prototypes risk hallucinating threat intelligence, leaking sensitive data, or executing unsafe actions without human oversight.

This project addresses these gaps by building a **defensive, human-supervised, multi-agent AI SOC platform** that combines leakage-free machine learning intrusion detection, grounded hybrid Retrieval-Augmented Generation (RAG), transparent risk scoring, Human-in-the-Loop (HITL) containment approvals, and production MLOps/LLMOps observability.

---

## 2. Project Objectives

1. **Automated Network Threat Detection:** Train and evaluate Random Forest, XGBoost, soft-voting Ensemble, and Isolation Forest models on CIC-IDS2017 without data leakage, exposing predictions and feature-deviation explanations via FastAPI.
2. **Autonomous Multi-Agent Orchestration:** Implement six specialized AI agents coordinated by LangGraph (`StateGraph`) with conditional fast-path routing for benign traffic.
3. **Grounded Threat Intelligence (RAG):** Index MITRE ATT&CK, NIST, CISA, and SOC IR playbooks into ChromaDB + BM25 hybrid retrieval with strict citation verification and clear separation between verified evidence and AI hypotheses.
4. **Transparent Risk & Safe Response:** Compute explainable 0–100 risk scores (`Low`, `Medium`, `High`, `Critical`) and enforce RBAC-protected (`lead`/`admin`) human approval before executing simulated containment actions.
5. **Production MLOps & LLMOps:** Integrate MLflow tracking, DVC dataset versioning, PSI/KS data drift detection, RAGAS/retrieval evaluation, Prometheus/Grafana monitoring, Docker Compose, and GitHub Actions CI/CD.
6. **Security-by-Design:** Treat all uploaded logs and retrieved documents as untrusted data with prompt-injection scanning, disallow LLM-generated shell execution, and maintain an immutable PostgreSQL audit log.

---

## 3. Literature Review Suggestions

For your academic report's Chapter 2 (Literature Survey), review and compare works across these five themes:
1. **Network Intrusion Detection & CIC-IDS2017:** Sharafaldin et al. (2018), *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"* (CIC-IDS2017 benchmark, flow features, class imbalance, and cleaning pitfalls).
2. **Ensemble & Anomaly-Based IDS:** Studies comparing Random Forest, XGBoost, and Isolation Forest for combining supervised known-attack classification with unsupervised zero-day anomaly detection.
3. **Retrieval-Augmented Generation (RAG) & Hybrid Search:** Lewis et al. (2020) on RAG; Reciprocal Rank Fusion (RRF) combining dense vector embeddings with BM25 lexical search for exact CVE/MITRE ID matching.
4. **Multi-Agent LLM Systems & Guardrails:** LangGraph stateful agent workflows, Human-in-the-Loop (HITL) safety gates, and OWASP LLM Top 10 (specifically LLM01 Prompt Injection & LLM06 Excessive Agency).
5. **MLOps & LLMOps Evaluation:** Es et al. (2023) *"RAGAS: Automated Evaluation of Retrieval Augmented Generation"*, Population Stability Index (PSI) for data drift, and continuous validation gates in CI/CD.

---

## 4. Methodology

1. **Data Pipeline (Anti-Leakage):** Raw CIC-IDS2017 CSVs are cleaned (whitespace/duplicate column removal, `±inf` → `NaN`, identifier dropping, row-wise ratio feature engineering) and deduplicated **before** stratified 70% / 15% / 15% train/validation/test splitting. Imputers, clippers, `StandardScaler`, `LabelEncoder`, and drift reference histograms are fit **exclusively on `X_train`**. Isolation Forest is fit on `BENIGN` training flows only.
2. **Hybrid RAG Pipeline:** Documents are parsed (`.pdf`, `.md`, `.txt`, `.json`), chunked along heading/paragraph boundaries with overlap, embedded using `sentence-transformers/all-MiniLM-L6-v2` into ChromaDB, and fused with `BM25` via Reciprocal Rank Fusion (RRF). Retrieved chunks pass through `prompt_guard.py`, and emitted `[CIT-N]` tags are validated against retrieved evidence.
3. **Six-Agent LangGraph Workflow:**
   - **Agent 1 (Monitoring):** Normalizes incoming events, extracts IOCs, flags prompt injections, persists `security_events`.
   - **Agent 2 (ML Detection):** Runs RF, XGBoost, Ensemble, and Isolation Forest + z-score explanations, persists `threat_detections`.
   - **Agent 3 (Investigation):** Correlates events in a 30-minute IP window, maps suspected attack patterns, persists `investigations`.
   - **Agent 4 (RAG Intel):** Retrieves and cites MITRE/NIST/CISA guidance, persists `threat_intel_references`.
   - **Agent 5 (Risk):** Computes weighted 0–100 score across 6 factors, persists `risk_assessments`.
   - **Agent 6 (Response):** Generates Markdown reports, queues allowlisted simulated actions, creates `analyst_approvals`, and writes `audit_logs`.

---

## 5. Module Descriptions

| Module | Location | Responsibility |
|---|---|---|
| Core & Database | `backend/app/core/`, `backend/app/db/` | Settings, bcrypt/JWT auth, RBAC, prompt-injection guard, 10-table SQLAlchemy ORM + Alembic |
| Machine Learning | `backend/app/ml/` | Leakage-free preprocessing, RF/XGBoost/IF training, MLflow logging, local explanations, PSI/KS drift, validation gate |
| RAG Knowledge Base | `backend/app/rag/` | Multi-format ingestion, ChromaDB store, hybrid BM25+vector RRF retriever, citation verifier, RAGAS evaluator |
| Multi-Agent AI | `backend/app/agents/`, `backend/app/services/` | 6 LangGraph agents, Gemini/Ollama LLM wrapper, HITL RBAC simulator, telemetry & audit logger |
| FastAPI Backend | `backend/app/api/`, `backend/app/main.py` | REST API v1, CSV/JSON upload, security headers, Prometheus `/metrics` |
| SOC Frontend | `frontend/src/` | Dark-theme React + Tailwind dashboard with 7 interactive pages & Recharts visualizations |
| DevOps & Monitoring | `docker-compose.yml`, `monitoring/`, `.github/` | 6-service Docker stack, Prometheus + Grafana provisioning, GitHub Actions CI/CD |

---

## 6. Software and Hardware Requirements

### Software Requirements
- **OS:** Windows 11 (or Linux / macOS)
- **Runtime:** Python 3.11, Node.js 20+ (tested on v24.13.1)
- **Database:** PostgreSQL 16 (SQLite supported for local unit testing)
- **Key Frameworks:** FastAPI, SQLAlchemy 2.0, Alembic, LangGraph, LangChain, Scikit-learn, XGBoost, ChromaDB, Sentence Transformers, MLflow, DVC, RAGAS, React 18, Vite, Tailwind CSS, Recharts
- **Container & Monitoring:** Docker Desktop (WSL 2), Prometheus, Grafana, GitHub Actions

### Hardware Requirements
- **Minimum (Development & Smoke Testing):** 8 GB RAM, 4-core CPU, 10 GB free disk space
- **Recommended (Full CIC-IDS2017 Training + Docker Stack):** 16 GB+ RAM, 8-core CPU (or NVIDIA GPU optional), 25 GB free SSD space

---

## 7. Testing Documentation

Automated verification is implemented with `pytest` and `ruff` in `backend/tests/`:

| Test Suite | File | What It Verifies | Observed Result |
|---|---|---|---|
| Module 1 | `tests/test_module1_core_and_db.py` | Config validation, bcrypt hashing, JWT expiry/RBAC, prompt-injection detection, action allowlist, 10-table ORM & check constraints | **10/10 Passed** |
| Module 2 | `tests/test_module2_ml.py` | Label normalization, zero-leakage split/fit, safe ratio features, RF/XGB/IF training + MLflow, inference & PSI/KS drift | **4/4 Passed** |
| Module 3 | `tests/test_module3_rag.py` | Overlapping chunking, MITRE/CVE metadata extraction, idempotent ChromaDB upsert, hybrid search, injection quarantine & citation stripping | **4/4 Passed** |
| Module 4 | `tests/test_module4_agents.py` | Full 6-agent DDoS pipeline, benign fast path, Tier-1 vs. Lead RBAC enforcement, shell-command rejection | **3/3 Passed** |
| Module 5 | `tests/test_module5_api.py` | `/health`, `/metrics`, auth register/login, 401/403 RBAC, event ingest, CSV upload, overview KPIs, MLOps endpoints | **2/2 Passed** |
| Module 7 | `tests/test_module7_ops.py` | RAG evaluation report generation & model validation gate pass/fail thresholds | **2/2 Passed** |
| **Total** | `pytest` + `ruff check app tests` | **Full automated backend suite & linter** | **25/25 Passed, 0 Lint Errors** |

---

## 8. Results and Performance Evaluation

### Observed Verification Results (Smoke-Test & RAG Benchmark)
- **Model Validation Gate (`smoke-test-v1` on synthetic smoke CSV):** `accuracy = 1.0`, `f1_macro = 1.0`, `false_positive_rate = 0.0` (verified pipeline mechanics; *do not report synthetic smoke metrics as CIC-IDS2017 academic results*).
- **RAG Retrieval Evaluation (`data/eval/rag_eval_dataset.json`, 10 questions, `top_k = 4`):**
  - `source_hit_rate`: **1.00** (100% of expected MITRE/NIST/CISA/Playbook sources retrieved)
  - `avg_keyword_recall`: **0.97** (97% expected technical keyword coverage)
  - `citation_validity_rate`: **1.00** (0 hallucinated `[CIT-N]` tags)

### Reporting Final CIC-IDS2017 Academic Metrics
After placing the official UNB CIC-IDS2017 CSVs into `data/raw/cicids2017/` and running:
```powershell
python -m app.ml.train --data-dir ../data/raw/cicids2017 --mode multiclass --max-rows 200000 --n-estimators 200
```
Record the exact printed test-split metrics (`accuracy`, `precision_macro`, `recall_macro`, `f1_macro`, `false_positive_rate`, `roc_auc`) and include the generated confusion matrices (`artifacts/reports/<version>/cm_*.png`) and `model_comparison.png` directly in this section.

---

## 9. Future Enhancements

1. **Streaming Packet / SIEM Ingestion:** Add Kafka or Zeek/Suricata live log streaming into Agent 1 for continuous real-time SOC ingestion.
2. **SHAP / LIME Deep Explanations:** Supplement fast z-score × importance explanations with exact TreeSHAP values for individual alerts.
3. **Automated Scheduled Retraining:** Trigger DVC + MLflow retraining workflows automatically when PSI drift exceeds `0.20`.
4. **Expanded Threat Feeds:** Periodically sync live CISA KEV JSON and MITRE ATT&CK STIX bundles into ChromaDB.
5. **Multi-Tenant RBAC & SSO:** Add OAuth2/OIDC enterprise login and per-organization workspace isolation.
