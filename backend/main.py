"""
ForensiX - Main Application Entry Point
FastAPI app with all routers, middleware, WebSocket, and startup events
"""
import os
import json
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from config import settings
from database import init_db, get_db
from core.logging_config import setup_logging
from core.security import get_current_user, decode_token
from services.websocket_manager import ws_manager

# Setup logging first
setup_logging()
logger = logging.getLogger(__name__)

# Silence SQLAlchemy query noise
logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
logging.getLogger("sqlalchemy.pool").setLevel(logging.WARNING)

# Import routers
from routers.auth import router as auth_router
from routers.cases import router as cases_router
from routers.upload import router as upload_router
from routers.analysis import router as analysis_router
from routers.recovery import router as recovery_router
from routers.reports import router as reports_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown lifecycle."""
    logger.info("=" * 60)
    logger.info("  ForensiX Digital Forensics Platform - Starting Up")
    logger.info(f"  Version: {settings.APP_VERSION}")
    logger.info("=" * 60)

    # Initialize database
    init_db()
    logger.info("Database initialized")

    # Seed default admin user if no users exist
    await seed_default_user()

    logger.info("ForensiX ready - listening on http://0.0.0.0:8000")
    logger.info(f"API docs: http://0.0.0.0:8000/docs")

    yield

    logger.info("ForensiX shutting down...")


async def seed_default_user():
    """Create default admin user on first run."""
    from database import SessionLocal
    from models.user import User
    from core.security import get_password_hash

    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            admin = User(
                username="admin",
                email="admin@forensix.local",
                full_name="System Administrator",
                hashed_password=get_password_hash("Admin@12345"),
                role="admin",
                is_active=True,
                is_superuser=True,
                department="Digital Forensics",
                badge_number="FX-001",
            )
            db.add(admin)

            analyst = User(
                username="analyst",
                email="analyst@forensix.local",
                full_name="Demo Analyst",
                hashed_password=get_password_hash("Analyst@12345"),
                role="analyst",
                is_active=True,
                department="Cyber Investigations",
                badge_number="FX-002",
            )
            db.add(analyst)
            db.commit()
            logger.info("Default users created: admin / Admin@12345, analyst / Analyst@12345")
    except Exception as e:
        logger.error(f"Failed to seed users: {e}")
    finally:
        db.close()


# ─── CREATE APPLICATION ──────────────────────────────────────────────────────

app = FastAPI(
    title=settings.APP_NAME,
    description=settings.APP_DESCRIPTION,
    version=settings.APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
)

# ─── MIDDLEWARE ──────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

app.add_middleware(GZipMiddleware, minimum_size=1000)


# Request logging middleware
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
import time


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        response = await call_next(request)
        duration = time.time() - start
        logger.debug(
            f"{request.method} {request.url.path} "
            f"-> {response.status_code} ({duration:.3f}s)"
        )
        return response


app.add_middleware(RequestLoggingMiddleware)

# ─── ROUTERS ─────────────────────────────────────────────────────────────────

PREFIX = settings.API_V1_STR

app.include_router(auth_router, prefix=PREFIX)
app.include_router(cases_router, prefix=PREFIX)
app.include_router(upload_router, prefix=PREFIX)
app.include_router(analysis_router, prefix=PREFIX)
app.include_router(recovery_router, prefix=PREFIX)
app.include_router(reports_router, prefix=PREFIX)

# ─── WEBSOCKET ───────────────────────────────────────────────────────────────

security_bearer = HTTPBearer(auto_error=False)


@app.websocket("/ws/{user_id}")
async def websocket_endpoint(websocket: WebSocket, user_id: int):
    """WebSocket endpoint for real-time updates."""
    # Authenticate via query param token
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close(code=4001, reason="Authentication required")
        return

    try:
        payload = decode_token(token)
        if int(payload.get("sub", 0)) != user_id:
            await websocket.close(code=4003, reason="Unauthorized")
            return
    except Exception:
        await websocket.close(code=4001, reason="Invalid token")
        return

    await ws_manager.connect(websocket, user_id)

    try:
        while True:
            data = await websocket.receive_text()
            try:
                message = json.loads(data)
                # Handle ping/pong
                if message.get("type") == "ping":
                    await websocket.send_json({"type": "pong", "timestamp": str(__import__("datetime").datetime.now())})
            except Exception:
                pass
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, user_id)
        logger.info(f"WebSocket disconnected: user_id={user_id}")


# ─── HEALTH & UTILITY ENDPOINTS ──────────────────────────────────────────────

@app.get("/health")
async def health_check():
    """Health check endpoint."""
    from database import engine
    try:
        with engine.connect() as conn:
            conn.execute(__import__("sqlalchemy").text("SELECT 1"))
        db_status = "healthy"
    except Exception as e:
        db_status = f"error: {str(e)}"

    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "database": db_status,
        "active_ws_connections": ws_manager.total_connections(),
    }


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "description": settings.APP_DESCRIPTION,
        "docs": "/docs",
        "api": settings.API_V1_STR,
        "status": "operational",
    }


@app.get(f"{PREFIX}/audit-logs")
async def get_audit_logs(
    page: int = 1,
    page_size: int = 50,
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer),
    db: Session = Depends(get_db),
):
    """Get audit logs (admin only)."""
    current_user = get_current_user(credentials, db)
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    from models.report import AuditLog
    from sqlalchemy import desc

    total = db.query(AuditLog).count()
    logs = (
        db.query(AuditLog)
        .order_by(desc(AuditLog.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return {
        "total": total,
        "page": page,
        "logs": [
            {
                "id": log.id,
                "user_id": log.user_id,
                "action": log.action,
                "resource_type": log.resource_type,
                "resource_id": log.resource_id,
                "description": log.description,
                "status": log.status,
                "ip_address": log.ip_address,
                "created_at": log.created_at.isoformat() if log.created_at else None,
            }
            for log in logs
        ],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level=settings.LOG_LEVEL.lower(),
    )