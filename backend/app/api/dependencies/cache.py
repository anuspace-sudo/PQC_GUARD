from fastapi import Request

from app.services.cache import CacheService


def get_cache_service(request: Request) -> CacheService:
    return request.app.state.cache_service
