"""Central API router aggregating all Stage 0 route modules."""

from fastapi import APIRouter

from app.api.routes import (
    activity,
    cases,
    correlations,
    dashboard,
    detections,
    evidence,
    explorer,
    health,
    integrity,
    logs,
    timeline,
)

api_router = APIRouter(prefix="/api")

api_router.include_router(health.router, tags=["System"])
api_router.include_router(dashboard.router, tags=["Dashboard"])
api_router.include_router(cases.router, tags=["Cases"])
api_router.include_router(evidence.router, tags=["Evidence"])
api_router.include_router(explorer.router, tags=["Evidence Explorer"])
api_router.include_router(integrity.router, tags=["Evidence Integrity"])
api_router.include_router(logs.router, tags=["Log Processing"])
api_router.include_router(timeline.router, tags=["Incident Timeline"])
api_router.include_router(detections.router, tags=["Suspicious Activity Detection"])
api_router.include_router(correlations.router, tags=["Event Correlation"])
api_router.include_router(activity.router, tags=["Activity"])
