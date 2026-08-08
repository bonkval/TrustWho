"""FastAPI application for URL scanning."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from .blacklist import LocalBlacklist, UrlhausClient
from .config import Settings
from .detector import UrlDetector
from .model import LexicalModel
from .url_utils import InvalidUrl


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=4096, examples=["https://example.org/"])


class ScanResponse(BaseModel):
    scan_id: str
    scanned_at: str
    url: str
    normalized_url: str
    verdict: str
    risk_level: str
    summary: str
    confidence: float
    malicious_probability: float
    reasons: list[str]
    blacklist: dict[str, object]
    model: dict[str, str]
    url_details: dict[str, object]
    features: dict[str, float]


def build_detector(settings: Settings) -> UrlDetector:
    urlhaus = None
    if settings.urlhaus_enabled:
        if not settings.urlhaus_auth_key:
            raise RuntimeError("URLHAUS_ENABLED is true but URLHAUS_AUTH_KEY is empty")
        urlhaus = UrlhausClient(
            settings.urlhaus_auth_key,
            settings.urlhaus_endpoint,
            settings.urlhaus_timeout_seconds,
            settings.urlhaus_cache_ttl_seconds,
        )
    return UrlDetector(
        LocalBlacklist(settings.blacklist_dir),
        LexicalModel(settings.model_path),
        settings.malicious_threshold,
        urlhaus,
        settings.max_url_length,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    app.state.detector = build_detector(settings)
    yield


app = FastAPI(
    title="TrustWho? URL Detector",
    version=__version__,
    description="Local-first blacklist and lexical ML URL risk classification.",
    lifespan=lifespan,
)

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path not in {"/docs", "/redoc", "/openapi.json"}:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
    return response


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(WEB_DIR / "index.html")


@app.get("/health")
async def health(request: Request) -> dict[str, object]:
    detector: UrlDetector = request.app.state.detector
    return {
        "status": "ok" if detector.model.model is not None else "degraded",
        "model_loaded": detector.model.model is not None,
        "urlhaus_enabled": detector.urlhaus is not None,
        "blacklist_counts": detector.local_blacklist.counts,
        "version": __version__,
    }


@app.post("/scan", response_model=ScanResponse)
async def scan(body: ScanRequest, request: Request) -> dict[str, object]:
    detector: UrlDetector = request.app.state.detector
    try:
        result = await run_in_threadpool(detector.scan, body.url)
    except InvalidUrl as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return result.to_dict()


def run() -> None:
    import uvicorn

    uvicorn.run("url_detector.api:app", host="127.0.0.1", port=8000)
