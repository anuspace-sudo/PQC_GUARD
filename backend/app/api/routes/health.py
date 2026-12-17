from fastapi import APIRouter, Request, Response

from app.schemas.health import HealthResponse

router = APIRouter()


@router.get("", response_model=HealthResponse)
async def get_health(request: Request, response: Response) -> HealthResponse:
    health = await request.app.state.health_service.get_health()
    if health.status != "ok":
        response.status_code = 503
    return health
