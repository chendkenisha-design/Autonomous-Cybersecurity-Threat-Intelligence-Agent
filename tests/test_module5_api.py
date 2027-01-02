"""Module 5 FastAPI integration tests using TestClient and isolated in-memory SQLite."""

from __future__ import annotations

import io
from collections.abc import Generator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import UserRole, hash_password
from app.db.models import User
from app.db.session import get_db, init_db
from app.main import app


@pytest.fixture()
def client_and_db(monkeypatch: pytest.MonkeyPatch) -> Generator[tuple[TestClient, Session], None, None]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    init_db(engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    # Patch ML predictor and RAG retriever so API integration test runs offline cleanly
    def _mock_predict(_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "model_version_tag": "api-test-v1",
                "predicted_label": "DDoS",
                "is_malicious": True,
                "confidence": 0.94,
                "anomaly_score": 0.89,
                "is_anomaly": True,
                "rf_prediction": "DDoS",
                "xgb_prediction": "DDoS",
                "explanation": {"method": "test", "top_features": []},
            }
        ]

    class _MockRetriever:
        def retrieve(self, _query: str, top_k: int = 4, **_kwargs):
            return []

    monkeypatch.setattr("app.agents.detection_agent.predict_events", _mock_predict)
    monkeypatch.setattr("app.agents.intel_agent._get_default_retriever", lambda: _MockRetriever())
    app.dependency_overrides[get_db] = _override_get_db

    db = TestingSession()
    lead = User(
        email="lead@soc.local",
        full_name="SOC Lead",
        password_hash=hash_password("LeadPass!2026"),
        role=UserRole.LEAD.value,
    )
    db.add(lead)
    db.commit()

    with TestClient(app) as client:
        yield client, db

    db.close()
    app.dependency_overrides.clear()
    engine.dispose()


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_and_prometheus_metrics(client_and_db) -> None:
    client, _ = client_and_db
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["simulation_mode"] is True

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "soc_http_requests_total" in metrics.text


def test_auth_ingest_csv_rbac_approval_and_mlops(client_and_db) -> None:
    client, _ = client_and_db

    # Protected route requires token
    assert client.get("/api/v1/dashboard/overview").status_code == 401

    # Register new analyst (always assigned least-privilege `analyst`)
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "tier1@soc.local",
            "full_name": "Tier One",
            "password": "StrongPassword!123",
        },
    )
    assert reg.status_code == 201
    analyst_token = reg.json()["access_token"]
    assert reg.json()["user"]["role"] == "analyst"

    # Bad login fails with 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "tier1@soc.local", "password": "wrong"},
        ).status_code
        == 401
    )

    # Ingest single event -> runs 6-agent LangGraph pipeline
    ingest = client.post(
        "/api/v1/events/ingest",
        headers=_auth_header(analyst_token),
        json={
            "source_system": "api_test",
            "event": {
                "src_ip": "192.168.10.44",
                "dst_ip": "10.0.0.5",
                "dst_port": 80,
                "Total Fwd Packets": 300,
                "Flow Duration": 4000,
            },
        },
    )
    assert ingest.status_code == 201
    data = ingest.json()
    assert data["detection"]["predicted_label"] == "DDoS"
    assert data["risk"]["risk_level"] in ("High", "Critical")
    assert data["pending_approvals_count"] >= 1

    # Upload CSV batch
    csv_content = (
        "src_ip,dst_ip,Destination Port,Total Fwd Packets,Flow Duration\n"
        "192.168.10.45,10.0.0.5,80,250,5000\n"
    )
    upload = client.post(
        "/api/v1/events/upload?max_rows=5",
        headers=_auth_header(analyst_token),
        files={"file": ("test_logs.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")},
    )
    assert upload.status_code == 201
    assert upload.json()["processed_count"] == 1
    assert upload.json()["threats_detected"] == 1

    # Overview reflects real ingested events
    overview = client.get("/api/v1/dashboard/overview", headers=_auth_header(analyst_token))
    assert overview.status_code == 200
    assert overview.json()["kpis"]["total_events"] == 2
    assert overview.json()["kpis"]["detected_threats"] == 2

    # RBAC: analyst gets 403 trying to approve containment
    approvals = client.get("/api/v1/approvals", headers=_auth_header(analyst_token)).json()
    approval_id = approvals[0]["id"]
    forbidden = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=_auth_header(analyst_token),
        json={"decision": "approved"},
    )
    assert forbidden.status_code == 403

    # Login as SOC Lead -> approval succeeds safely
    lead_login = client.post(
        "/api/v1/auth/login",
        json={"email": "lead@soc.local", "password": "LeadPass!2026"},
    )
    assert lead_login.status_code == 200
    lead_token = lead_login.json()["access_token"]

    approved = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=_auth_header(lead_token),
        json={"decision": "approved", "analyst_notes": "Approved in lab test."},
    )
    assert approved.status_code == 200
    assert approved.json()["execution_result"]["simulated"] is True

    # Verify investigation, risk, incident, audit log & MLOps/LLMOps endpoints
    assert len(client.get("/api/v1/investigations", headers=_auth_header(lead_token)).json()) == 2
    assert len(client.get("/api/v1/risks", headers=_auth_header(lead_token)).json()) == 2
    assert len(client.get("/api/v1/incidents", headers=_auth_header(lead_token)).json()) == 2
    assert len(client.get("/api/v1/audit-logs", headers=_auth_header(lead_token)).json()) >= 10
    assert client.get("/api/v1/mlops/llmops", headers=_auth_header(lead_token)).status_code == 200
    assert client.get("/api/v1/mlops/rag-eval", headers=_auth_header(lead_token)).status_code == 200
    assert client.get("/api/v1/mlops/api-stats", headers=_auth_header(lead_token)).status_code == 200
