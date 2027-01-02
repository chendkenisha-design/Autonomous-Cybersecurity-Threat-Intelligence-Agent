# System Architecture & UML / ER / DFD Diagrams

All diagrams below reflect the exact implemented codebase in `autonomous-soc-agent/`.

---

## 1. Complete System Architecture Diagram

```mermaid
flowchart TD
    subgraph UI["Frontend — React 18 + Vite + Tailwind CSS (Dark SOC)"]
        P1["Overview Dashboard"]
        P2["Threat Detection"]
        P3["AI Investigation"]
        P4["Threat Intelligence"]
        P5["Risk Assessment"]
        P6["Incident Response"]
        P7["MLOps & LLMOps"]
    end

    subgraph API["Backend — FastAPI + JWT/RBAC + Security Headers"]
        GW["REST API v1 (/api/v1/*)"]
        PROM["Prometheus Metrics (/metrics)"]
        GUARD["Prompt-Injection Guard (prompt_guard.py)"]
    end

    subgraph ORCH["Multi-Agent Orchestrator — LangGraph StateGraph"]
        A1["Agent 1: Security Monitoring"]
        A2["Agent 2: ML Threat Detection"]
        A3["Agent 3: Threat Investigation"]
        A4["Agent 4: RAG Threat Intelligence"]
        A5["Agent 5: Risk Assessment"]
        A6["Agent 6: Incident Response & Reporting"]
        HITL["HITL Approval Gate (lead / admin RBAC)"]
        SIM["Lab-Safe Action Simulator"]

        A1 --> A2
        A2 -->|Suspicious / Anomaly / Injection| A3
        A2 -->|Clean Benign Fast Path| A5
        A3 --> A4
        A4 --> A5
        A5 --> A6
        A6 --> HITL
        HITL -->|Approved| SIM
    end

    subgraph DATA["Persistence, ML & Knowledge Layer"]
        PG[("PostgreSQL 16 (10 Tables)")]
        CH[("ChromaDB Vector Store")]
        BM25[("BM25 Keyword Index")]
        ML["RF + XGBoost + Isolation Forest"]
        LLM["Gemini API / Local Ollama"]
    end

    subgraph OPS["MLOps, LLMOps & CI/CD"]
        MLF["MLflow Tracking"]
        DVC["DVC Dataset Versioning"]
        RAGAS["RAGAS + Retrieval Eval"]
        LS["LangSmith Tracing"]
        GRAF["Prometheus + Grafana"]
        GHA["GitHub Actions CI/CD"]
    end

    UI <-->|"HTTPS / JSON + Bearer JWT"| GW
    GW --> GUARD --> ORCH
    GW <--> PG
    A1 <--> PG
    A2 <--> ML
    A3 <--> LLM
    A4 <--> CH
    A4 <--> BM25
    A4 <--> LLM
    A6 <--> PG
    ML --> MLF
    ML --> DVC
    A4 --> RAGAS
    ORCH --> LS
    PROM --> GRAF
    GHA --> GW
```

---

## 2. Data Flow Diagram (DFD)

### 2.1 Level 0 — Context Diagram

```mermaid
flowchart LR
    Analyst(["SOC Analyst / Lead"])
    Admin(["System Admin"])
    KB[("MITRE / NIST / CISA Docs")]
    DS[("CIC-IDS2017 Dataset")]
    SYS(["Autonomous SOC Platform"])

    Analyst -->|"Logs (CSV/JSON), RAG Queries, Approvals"| SYS
    SYS -->|"Alerts, Investigations, Risk Scores, Reports, Audit Logs"| Analyst
    Admin -->|"Model Training, KB Indexing, Drift Checks"| SYS
    SYS -->|"MLflow Metrics, RAGAS Reports, Prometheus Telemetry"| Admin
    KB -->|"Ingested & Chunked Knowledge"| SYS
    DS -->|"Training / Validation / Test Splits"| SYS
```

### 2.2 Level 1 — Detailed Processing Flow

```mermaid
flowchart TD
    InLogs(["Uploaded CSV/JSON or API Event"]) --> P1["1.0 Monitor & Normalize (Agent 1)"]
    P1 -->|Write| D1[("security_events")]
    P1 --> P2["2.0 ML Detection & Anomaly Score (Agent 2)"]
    D2[("model_versions + joblib")] --> P2
    P2 -->|Write| D3[("threat_detections")]
    P2 -->|If Malicious/Anomalous| P3["3.0 Event Correlation & Investigation (Agent 3)"]
    D1 -->|30-min IP Window| P3
    P3 -->|Write| D4[("investigations")]
    P3 --> P4["4.0 Hybrid RAG Retrieval & Citations (Agent 4)"]
    D5[("ChromaDB + BM25 Index")] --> P4
    P4 -->|Write| D6[("threat_intel_references")]
    P4 --> P5["5.0 Weighted Risk Scoring (Agent 5)"]
    P2 -->|Benign Fast Path| P5
    P5 -->|Write| D7[("risk_assessments")]
    P5 --> P6["6.0 Report & HITL Queue (Agent 6)"]
    P6 -->|Write| D8[("incident_reports + analyst_approvals")]
    Analyst(["SOC Lead / Admin"]) -->|Approve / Reject| P7["7.0 Lab Action Simulator & Audit"]
    D8 --> P7
    P7 -->|Write| D9[("audit_logs")]
```

---

## 3. Use Case Diagram

```mermaid
flowchart LR
    T1(["Tier-1 SOC Analyst"])
    Lead(["SOC Lead / Admin"])
    Eng(["ML / Platform Engineer"])

    subgraph Platform["Autonomous SOC Platform"]
        UC1(("Sign In / Register"))
        UC2(("View Overview KPIs & Charts"))
        UC3(("Upload Logs & View ML Explanations"))
        UC4(("Inspect AI Investigations"))
        UC5(("Search RAG Threat Intel"))
        UC6(("Review Risk Breakdowns"))
        UC7(("Approve / Reject Containment"))
        UC8(("Inspect Audit Logs"))
        UC9(("Train / Validate Models & Check Drift"))
        UC10(("View RAGAS & Agent Traces"))
    end

    T1 --- UC1
    T1 --- UC2
    T1 --- UC3
    T1 --- UC4
    T1 --- UC5
    T1 --- UC6
    T1 --- UC8

    Lead --- UC1
    Lead --- UC2
    Lead --- UC3
    Lead --- UC4
    Lead --- UC5
    Lead --- UC6
    Lead --- UC7
    Lead --- UC8

    Eng --- UC9
    Eng --- UC10
```

---

## 4. UML Component Diagram

```mermaid
flowchart TB
    subgraph FE["Frontend Container (Nginx + React SPA)"]
        Pages["7 Dashboard Pages + Login"]
        AuthCtx["AuthContext (JWT)"]
        ApiClient["Axios Client"]
        Pages --> AuthCtx --> ApiClient
    end

    subgraph BE["Backend Container (FastAPI + Uvicorn)"]
        Routers["API v1 Routers (auth, dashboard, events, investigations, intel, incidents, mlops)"]
        Sec["Security & Prompt Guard"]
        LangGraph["LangGraph Orchestrator (6 Agents)"]
        MLMod["ML Module (preprocessing, train, predict, drift, validate_model)"]
        RAGMod["RAG Module (ingest, vectorstore, retriever, citations, evaluate_rag)"]
        Services["Services (simulator, audit, telemetry)"]

        Routers --> Sec
        Routers --> LangGraph
        LangGraph --> MLMod
        LangGraph --> RAGMod
        LangGraph --> Services
    end

    subgraph Infra["Infrastructure & Storage"]
        PG[("PostgreSQL 16")]
        Chroma[("ChromaDB")]
        MLflow["MLflow Server"]
        Prom["Prometheus"]
        Graf["Grafana"]
    end

    ApiClient -->|"REST /api/v1/*"| Routers
    Routers --> PG
    LangGraph --> PG
    RAGMod --> Chroma
    MLMod --> MLflow
    BE -->|"/metrics"| Prom --> Graf
```

---

## 5. Sequence Diagram (Threat Ingestion & HITL Approval)

```mermaid
sequenceDiagram
    actor Analyst as SOC Analyst / Lead
    participant UI as React Dashboard
    participant API as FastAPI + Auth
    participant A1 as Agent 1 (Monitor)
    participant A2 as Agent 2 (ML)
    participant A3 as Agent 3 (Investigate)
    participant A4 as Agent 4 (RAG)
    participant A5 as Agent 5 (Risk)
    participant A6 as Agent 6 (Response)
    participant DB as PostgreSQL

    Analyst->>UI: Upload CSV or trigger event
    UI->>API: POST /api/v1/events/ingest (JWT)
    API->>A1: Raw event (untrusted)
    A1->>A1: Normalize, extract IOCs, scan prompt injection
    A1->>DB: Insert security_events + audit_logs
    A1->>A2: Normalized features
    A2->>A2: Run RF + XGBoost + Isolation Forest + z-score explanation
    A2->>DB: Insert threat_detections
    alt Suspicious or Anomalous
        A2->>A3: Escalate alert
        A3->>DB: Query 30-min correlated events
        A3->>DB: Insert investigations
        A3->>A4: Query MITRE/NIST/CISA
        A4->>A4: Hybrid Search (ChromaDB + BM25) + Citation Check
        A4->>DB: Insert threat_intel_references
        A4->>A5: Verified evidence + citations
    else Clean Benign Fast Path
        A2->>A5: Skip LLM/RAG to save latency & tokens
    end
    A5->>DB: Insert risk_assessments (0-100, Low..Critical)
    A5->>A6: Risk profile
    A6->>DB: Insert incident_reports + pending analyst_approvals
    API-->>UI: 201 Created (summary)
    Analyst->>UI: Click Approve (lead/admin role)
    UI->>API: POST /api/v1/approvals/{id}/decision
    API->>DB: Execute simulated action + update status + write audit_logs
```

---

## 6. Entity-Relationship (ER) Diagram (10 PostgreSQL Tables)

```mermaid
erDiagram
    users ||--o{ analyst_approvals : "reviews"
    users ||--o{ audit_logs : "triggers"
    security_events ||--o{ threat_detections : "analyzed_by"
    model_versions ||--o{ threat_detections : "produces"
    threat_detections ||--o{ investigations : "escalates_to"
    investigations ||--o{ threat_intel_references : "cites"
    investigations ||--|| risk_assessments : "scored_by"
    risk_assessments ||--|| incident_reports : "generates"
    incident_reports ||--o{ analyst_approvals : "requires"

    users {
        string id PK
        string email UK
        string full_name
        string password_hash
        string role
        boolean is_active
    }
    model_versions {
        string id PK
        string version UK
        string model_type
        string dataset_version
        string mlflow_run_id
        json metrics_json
        boolean is_active
    }
    security_events {
        string id PK
        datetime event_timestamp
        string src_ip
        string dst_ip
        int dst_port
        json iocs_json
        json features_json
    }
    threat_detections {
        string id PK
        string event_id FK
        string model_version_id FK
        string predicted_label
        boolean is_malicious
        float confidence
        float anomaly_score
        boolean is_anomaly
    }
    investigations {
        string id PK
        string detection_id FK
        string suspected_attack_pattern
        json correlated_event_ids_json
        json verified_evidence_json
        json ai_hypotheses_json
        boolean prompt_injection_flagged
    }
    threat_intel_references {
        string id PK
        string investigation_id FK
        string source_name
        string document_id
        string mitre_technique_id
        float relevance_score
        float rerank_score
    }
    risk_assessments {
        string id PK
        string investigation_id FK
        float risk_score
        string risk_level
        json factor_breakdown_json
    }
    incident_reports {
        string id PK
        string risk_assessment_id FK
        string title
        string status
        boolean simulation_mode
    }
    analyst_approvals {
        string id PK
        string incident_report_id FK
        string reviewer_id FK
        string action_type
        string decision
        json execution_result_json
    }
    audit_logs {
        string id PK
        string actor_user_id FK
        string actor_agent
        string action
        string entity_type
        string outcome
    }
```
