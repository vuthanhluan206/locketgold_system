from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.auth import router as auth_router
from app.database import lifespan
from app.middleware import SecurityMiddleware, effective_https, security_headers
from app.routers import management, subscribers
from app.locket_modifier import router as proxy_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="Locket Management & Proxy System",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.add_middleware(SecurityMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse({'detail': 'Invalid request'}, status_code=422)

    @app.exception_handler(PyMongoError)
    async def database_error(request: Request, exc: PyMongoError):
        actor = getattr(request.state, 'admin_email', None)
        if actor and request.method == 'POST' and (request.url.path == '/admin/add-account'
                or request.url.path.endswith(('/activate', '/revoke')) and '/accounts/' in request.url.path):
            await management.record_audit(request, {'email': actor}, 'GOLD_WRITE_FAILED', request.url.path)
        return JSONResponse({'detail': 'Database unavailable'}, status_code=503)

    @app.exception_handler(Exception)
    async def unhandled_error(request: Request, exc: Exception):
        nonce = getattr(request.state, 'csp_nonce', '')
        is_https = effective_https(request.scope, request.headers)
        return JSONResponse(
            {'detail': 'Internal server error'},
            status_code=500,
            headers=security_headers(nonce, is_https),
        )

    app.include_router(subscribers.router)
    app.include_router(management.router)
    app.include_router(auth_router)
    app.include_router(management.admin_router)
    app.include_router(proxy_router)
    return app


app = create_app()
