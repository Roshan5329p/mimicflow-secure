"""MimicFlow Secure — FastAPI application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import config, storage
from app.routes import run as run_routes
from app.routes import security as security_routes
from app.routes import teach as teach_routes
from app.routes import workflows as workflow_routes


@asynccontextmanager
async def lifespan(_app: FastAPI):
    storage.init_db()
    yield


app = FastAPI(
    title="MimicFlow Secure API",
    description="Convert screen-recorded demonstrations into strictly validated, approval-gated AI workflows.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def log_validation_errors(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Log rejected schema/allowlist violations to the security audit log."""
    first_err = exc.errors()[0] if exc.errors() else {"msg": "Invalid request payload", "loc": []}
    loc = ".".join(str(p) for p in first_err.get("loc", []))
    reason = f"Schema rejected field '{loc}': {first_err.get('msg', 'Invalid input')}"
    storage.log_audit_event(
        event_type="SCHEMA_VALIDATION_REJECTED",
        status="REJECTED",
        action=f"{request.method} {request.url.path}",
        reason=reason,
    )
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(exc.errors())})


@app.get("/api/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "gemini_configured": config.settings.gemini_configured,
        "model": config.settings.gemini_model,
    }


app.include_router(teach_routes.router, prefix="/api")
app.include_router(workflow_routes.router, prefix="/api")
app.include_router(run_routes.router, prefix="/api")
app.include_router(security_routes.router, prefix="/api")
