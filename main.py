"""FastAPI application entry point with CORS, security headers, and Prometheus metrics."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from app.api.v1.mlops import api_runtime_stats
from app.api.v1.router import api_v1_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.db.session import init_db

REQUEST_COUNT = Counter(
    "soc_http_requests_total",
    "Total HTTP requests served by the Autonomous SOC API",
    ["method", "path", "status"],
)
REQUEST_LATENCY = Histogram(
    "soc_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "path"],
)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Configure structured logging and verify database tables exist on startup."""
    configure_logging("INFO")
    init_db()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Defensive Autonomous Cybersecurity Threat Intelligence and Incident Response Agent API "
        "(Multi-Agent LangGraph + ML + RAG + MLOps + LLMOps)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def observability_and_security_headers(request: Request, call_next) -> Response:
    """Attach security headers and record Prometheus/API latency telemetry."""
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_s = time.perf_counter() - start
    elapsed_ms = elapsed_s * 1000.0

    # Security response headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"

    route = request.scope.get("route")
    path_label = getattr(route, "path", request.url.path)
    REQUEST_COUNT.labels(request.method, path_label, str(response.status_code)).inc()
    REQUEST_LATENCY.labels(request.method, path_label).observe(elapsed_s)

    if path_label not in ("/metrics", "/health"):
        api_runtime_stats["total_requests"] += 1
        api_runtime_stats["total_latency_ms"] += elapsed_ms
        if response.status_code >= 400:
            api_runtime_stats["error_responses"] += 1

    return response


@app.get("/health", tags=["System"])
def health_check() -> dict[str, object]:
    """Lightweight liveness probe."""
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "simulation_mode": settings.SIMULATION_MODE,
    }


@app.get("/metrics", tags=["System"])
def prometheus_metrics() -> Response:
    """Expose Prometheus-compatible metrics for Grafana scraping."""
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


app.include_router(api_v1_router, prefix=settings.API_V1_PREFIX)
