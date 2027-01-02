"""Aggregates all API v1 routers."""

from fastapi import APIRouter

from app.api.v1 import auth, dashboard, events, incidents, intel, investigations, mlops

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(dashboard.router)
api_v1_router.include_router(events.router)
api_v1_router.include_router(investigations.router)
api_v1_router.include_router(intel.router)
api_v1_router.include_router(incidents.router)
api_v1_router.include_router(mlops.router)
