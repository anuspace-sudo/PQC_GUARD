import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.api.routes.admin import router as admin_router
from app.api.routes.assessments import router as assessments_router
from app.api.routes.auth import router as auth_router
from app.api.routes.digital_twins import router as digital_twins_router
from app.api.routes.health import router as health_router
from app.api.routes.local_lab import router as local_lab_router
from app.api.routes.websites import router as websites_router
from app.core.config import Settings, get_settings
from app.core.database import create_database_engine
from app.core.logging import configure_logging
from app.security.proxy import TrustedProxyMiddleware
from app.security.local_lab import LocalLabNetworkGuardMiddleware
from app.services.cache import CacheService
from app.services.health import HealthService
from app.services.rate_limit import (
    RateLimitExceededError,
    RateLimitService,
    RateLimitUnavailableError,
)
from app.services.redis import RedisConnectionManager

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    database_engine = create_database_engine(settings)
    redis_manager = RedisConnectionManager(settings.redis_url)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await redis_manager.connect()
        except (RedisError, TimeoutError, OSError) as exc:
            logger.warning("Redis startup ping failed: %s", type(exc).__name__)
        application.state.db_engine = database_engine
        application.state.session_factory = async_sessionmaker(
            database_engine, expire_on_commit=False
        )
        application.state.redis_manager = redis_manager
        application.state.cache_service = CacheService(
            redis_manager, settings.cache_ttl_seconds
        )
        application.state.rate_limit_service = RateLimitService(
            redis_manager, settings
        )
        application.state.health_service = HealthService(
            database_engine, redis_manager
        )
        try:
            yield
        finally:
            await redis_manager.close()
            await database_engine.dispose()

    application = FastAPI(title=settings.app_name, lifespan=lifespan)
    application.state.settings = settings
    application.state.db_engine = database_engine
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.trusted_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "X-CSRF-Token",
            "X-Input-Filename",
            "X-Source-Input-Authorization",
            "Idempotency-Key",
            "X-Request-ID",
        ],
    )
    application.add_middleware(
        TrustedProxyMiddleware,
        trusted_networks=settings.trusted_proxy_networks,
        require_https=settings.https_required,
    )
    application.add_middleware(
        LocalLabNetworkGuardMiddleware,
        network=settings.local_lab_network_subnet,
    )

    @application.exception_handler(Exception)
    async def handle_unexpected_exception(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error(
            "Unhandled %s while handling %s %s",
            type(exc).__name__,
            request.method,
            request.url.path,
        )
        return JSONResponse(
            status_code=500,
            content={"detail": "An unexpected error occurred."},
        )

    @application.exception_handler(RequestValidationError)
    async def handle_request_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={
                "detail": [
                    {"loc": error["loc"], "type": error["type"]}
                    for error in exc.errors()
                ]
            },
        )

    @application.exception_handler(RateLimitExceededError)
    async def handle_rate_limit(
        request: Request, exc: RateLimitExceededError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests. Please try again later."},
            headers={"Retry-After": str(exc.retry_after_seconds)},
        )

    @application.exception_handler(RateLimitUnavailableError)
    async def handle_rate_limit_unavailable(
        request: Request, exc: RateLimitUnavailableError
    ) -> JSONResponse:
        logger.error("Authentication rate limiting is unavailable")
        return JSONResponse(
            status_code=503,
            content={"detail": "Authentication is temporarily unavailable."},
        )

    @application.get("/", tags=["root"])
    async def root() -> dict[str, str]:
        return {"name": settings.app_name, "status": "ok"}

    application.include_router(health_router, prefix="/api/v1/health", tags=["health"])
    application.include_router(auth_router, prefix="/api/v1/auth", tags=["auth"])
    application.include_router(admin_router, prefix="/api/v1/admin", tags=["admin"])
    application.include_router(
        assessments_router, prefix="/api/v1/assessments", tags=["assessments"]
    )
    application.include_router(
        digital_twins_router, prefix="/api/v1", tags=["digital-twins"]
    )
    application.include_router(
        websites_router, prefix="/api/v1/websites", tags=["websites"]
    )
    application.include_router(
        local_lab_router, prefix="/api/v1/local-lab", tags=["local-lab"]
    )
    return application


app = create_app()
