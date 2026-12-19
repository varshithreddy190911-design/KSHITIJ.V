from fastapi import APIRouter

from app.api.v1 import crowdshield, health, scan, screenshot, url

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(scan.router)
api_router.include_router(url.router)
api_router.include_router(screenshot.router)
api_router.include_router(crowdshield.router)
