"""ARES - Autonomous Security Engineer - Main Application Factory."""

import asyncio
from functools import lru_cache
from typing import Optional

from fastapi import FastAPI, Request, Response
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import HTMLResponse, JSONResponse
from starlette.types import ASGIApp, Scope, Receive, Send, Message

from .config import get_settings
from .db.database import Database
from .api.v1 import router as api_router


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Strict CSP and security headers middleware."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        # Strict CSP - no external CDNs
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self' ws: wss:; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self'"
        )
        response.headers["Content-Security-Policy"] = csp

        return response


class CSPMiddleware:
    """CSP Middleware that properly handles static assets."""

    def __init__(self, app: ASGIApp, csp_value: str):
        self.app = app
        self.csp_value = csp_value

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                # Add CSP headers
                headers.append([b"content-security-policy", self.csp_value.encode()])
                headers.append([b"x-content-type-options", b"nosniff"])
                headers.append([b"x-frame-options", b"DENY"])
                headers.append([b"x-xss-protection", b"1; mode=block"])
                headers.append([b"referrer-policy", b"strict-origin-when-cross-origin"])
                headers.append([b"permissions-policy", b"geolocation=(), microphone=(), camera=()"])
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)


def get_csp() -> str:
    """Get the Content Security Policy value."""
    return (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )


def create_app() -> FastAPI:
    """Create and configure the FastAPI application.

    Returns:
        Configured FastAPI application instance.
    """
    app = FastAPI(
        title="ARES - Autonomous Security Engineer",
        description="""
        ARES is a world-first security platform that fuses DAST and SAST analysis,
        generates AI-assisted code fixes, runs regression tests, verifies remediation,
        and maintains cryptographic evidence chains.
        """,
        version="0.1.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )

    # Database instance
    db: Optional[Database] = None

    @app.on_event("startup")
    async def startup_event():
        nonlocal db
        # Initialize database
        from pathlib import Path
        db = Database(Path("ares.db"))
        await db.init_db()

    @app.on_event("shutdown")
    async def shutdown_event():
        nonlocal db
        if db:
            await db.close()

    # CORS for development (configure properly for production)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],  # Configure properly for production
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Apply security headers middleware
    app.add_middleware(SecurityHeadersMiddleware)

    # API router - must be before frontend mount to avoid route conflicts
    app.include_router(api_router, prefix="/api/v1")

    # Mount static files
    app.mount("/static", StaticFiles(directory="src/ares/static"), name="static")

    # Templates
    templates = Jinja2Templates(directory="src/ares/templates")

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        """Render the main dashboard."""
        return templates.TemplateResponse(
            "index.html",
            {
                "request": request,
                "title": "ARES - Autonomous Security Engineer",
                "version": "0.1.0",
            },
        )

    @app.get("/scan/{scan_id}", response_class=HTMLResponse)
    async def scan_detail(request: Request, scan_id: str):
        """Render scan detail page."""
        return templates.TemplateResponse(
            "scan.html",
            {
                "request": request,
                "scan_id": scan_id,
                "title": f"Scan {scan_id} - ARES",
            },
        )

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request):
        """Render settings page."""
        return templates.TemplateResponse(
            "settings.html",
            {
                "request": request,
                "title": "Settings - ARES",
            },
        )

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc):
        return HTMLResponse(
            "<h1>404 - Not Found</h1><p>The requested resource was not found.</p>",
            status_code=404,
        )

    @app.exception_handler(500)
    async def server_error_handler(request: Request, exc):
        return HTMLResponse(
            "<h1>500 - Internal Server Error</h1><p>An unexpected error occurred.</p>",
            status_code=500,
        )

    return app


# Create app instance for ASGI server
app = create_app()