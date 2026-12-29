"""ScamShield AI FastAPI application entry point with optional MongoDB persistence."""

import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import ALLOWED_ORIGINS, PROJECT_ROOT
from app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    safe_hash,
    verify_password,
)
from app.db.mongodb import db_manager
from app.schemas import (
    AnalyzeRequest,
    AnalyzeResponse,
    AuthResponse,
    FeedbackRequest,
    FeedbackResponse,
    FeedbackStatsResponse,
    HealthResponse,
    HistoryItem,
    HistoryResponse,
    LoginRequest,
    RegisterRequest,
    StatsResponse,
    URLAnalysisRequest,
    URLAnalysisResponse,
)
from app.services.ml_service import ml_service
from app.services.url_analyzer import analyze_url

# Privacy-preserving logger: never log raw user messages, passwords, or full URL query strings
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("scamshield.api")


def get_optional_user_id(authorization: Optional[str] = Header(default=None)) -> Optional[str]:
    """Extract authenticated user_id from Bearer token if provided and valid."""
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    payload = decode_access_token(parts[1].strip())
    return str(payload["sub"]) if payload and "sub" in payload else None


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        ml_service.load()
        logger.info("ML model loaded successfully: %s", ml_service.model_name)
    except Exception as exc:
        logger.error("Failed to load ML model at startup: %s", type(exc).__name__)

    # Connect to MongoDB gracefully — never block API startup if DB is down
    await db_manager.connect()
    yield
    await db_manager.close()


app = FastAPI(
    title="ScamShield AI API",
    description="Intelligent SMS, WhatsApp, multilingual, and offline URL scam detection API.",
    version="2.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=r"^chrome-extension://[a-z]{32}$|^moz-extension://[a-z0-9-]+$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    # Return field-level errors WITHOUT echoing back sensitive user input values
    sanitized_errors = [
        {"field": ".".join(str(loc) for loc in err.get("loc", [])), "message": err.get("msg")}
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"error": "Invalid request payload.", "details": sanitized_errors},
    )


@app.exception_handler(Exception)
async def global_exception_handler(_request: Request, exc: Exception):
    logger.error("Unhandled server error: %s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "An internal server error occurred while processing the request."},
    )


@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    db_ok = await db_manager.ping()
    return HealthResponse(
        status="ok" if ml_service.is_loaded else "degraded",
        model_loaded=ml_service.is_loaded,
        model_name=ml_service.model_name,
        database_connected=db_ok,
    )


# --- Authentication (minimal PII, scrypt-hashed passwords) ---

@app.post("/auth/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED, tags=["Auth"])
async def register_user(payload: RegisterRequest) -> AuthResponse:
    if not await db_manager.ping():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is temporarily unavailable. Please try registering later.",
        )

    existing = await db_manager.users.find_one({"email": payload.email})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    now = datetime.now(timezone.utc)
    user_doc = {
        "email": payload.email,
        "display_name": (payload.display_name or "").strip() or None,
        "password_hash": hash_password(payload.password),  # Never store plaintext
        "created_at": now,
        "last_login_at": now,
    }
    inserted = await db_manager.users.insert_one(user_doc)
    user_id = str(inserted.inserted_id)
    token = create_access_token(user_id=user_id, email=payload.email)
    logger.info("POST /auth/register | user_hash=%s", safe_hash(payload.email))
    return AuthResponse(
        access_token=token,
        user_id=user_id,
        email=payload.email,
        display_name=user_doc["display_name"],
    )


@app.post("/auth/login", response_model=AuthResponse, tags=["Auth"])
async def login_user(payload: LoginRequest) -> AuthResponse:
    if not await db_manager.ping():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is temporarily unavailable. Please try logging in later.",
        )

    user = await db_manager.users.find_one({"email": payload.email})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    await db_manager.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"last_login_at": datetime.now(timezone.utc)}},
    )
    user_id = str(user["_id"])
    token = create_access_token(user_id=user_id, email=user["email"])
    logger.info("POST /auth/login | user_hash=%s", safe_hash(payload.email))
    return AuthResponse(
        access_token=token,
        user_id=user_id,
        email=user["email"],
        display_name=user.get("display_name"),
    )


# --- Detection endpoints (always work even when MongoDB is unavailable) ---

@app.post("/analyze", response_model=AnalyzeResponse, tags=["Detection"])
async def analyze_message(
    payload: AnalyzeRequest,
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> AnalyzeResponse:
    if not ml_service.is_loaded:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML model is currently unavailable. Please train or load the model first.",
        )

    start = time.perf_counter()
    try:
        result = ml_service.analyze(payload.message)
    except Exception as exc:
        logger.error("Prediction error: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to analyze the message.",
        ) from exc

    # Best-effort persistence: never fail the request if MongoDB is offline
    scan_id = await db_manager.save_scan(
        raw_input=payload.message,
        result=result,
        scan_type="message",
        source=payload.source or "other",
        user_id=user_id,
    )
    result["scan_id"] = scan_id
    result["saved_to_db"] = scan_id is not None

    latency_ms = (time.perf_counter() - start) * 1000
    logger.info(
        "POST /analyze | msg_hash=%s | len=%d | source=%s | lang=%s | cat=%s | class=%s | risk=%d | saved=%s | latency_ms=%.1f",
        safe_hash(payload.message),
        len(payload.message),
        payload.source,
        result["detected_language"]["code"],
        result["primary_category"],
        result["classification"],
        result["risk_score"],
        result["saved_to_db"],
        latency_ms,
    )
    return AnalyzeResponse(**result)


@app.post("/analyze-url", response_model=URLAnalysisResponse, tags=["Detection"])
async def analyze_url_endpoint(
    payload: URLAnalysisRequest,
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> URLAnalysisResponse:
    start = time.perf_counter()
    result = analyze_url(payload.url)

    scan_id = await db_manager.save_scan(
        raw_input=payload.url,
        result={
            **result,
            "primary_category": "Phishing" if result["risk_score"] >= 25 else "None detected",
            "detected_language": {"code": "url"},
            "analysis_method": "offline_url_lexical",
            "model_name": "Offline URL Analyzer",
        },
        scan_type="url",
        source="url",
        user_id=user_id,
    )
    result["scan_id"] = scan_id
    result["saved_to_db"] = scan_id is not None

    latency_ms = (time.perf_counter() - start) * 1000
    logger.info(
        "POST /analyze-url | url_hash=%s | domain=%s | risk=%d | saved=%s | latency_ms=%.1f",
        safe_hash(payload.url),
        result["domain"],
        result["risk_score"],
        result["saved_to_db"],
        latency_ms,
    )
    return URLAnalysisResponse(**result)


@app.post("/feedback", response_model=FeedbackResponse, status_code=status.HTTP_201_CREATED, tags=["Feedback"])
async def submit_feedback(
    payload: FeedbackRequest,
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> FeedbackResponse:
    saved = await db_manager.save_feedback(
        payload=payload.model_dump(exclude_none=True),
        user_id=user_id,
    )
    logger.info(
        "POST /feedback | predicted=%s | correction=%s | helpful=%s | saved=%s",
        payload.predicted_classification,
        payload.user_correction,
        payload.helpful,
        saved,
    )
    return FeedbackResponse(received=True, saved_to_db=saved)


@app.get("/feedback/stats", response_model=FeedbackStatsResponse, tags=["Feedback"])
async def get_feedback_stats(
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> FeedbackStatsResponse:
    stats = await db_manager.get_feedback_stats(user_id=user_id)
    if stats is None:
        return FeedbackStatsResponse(
            db_available=False,
            note="MongoDB is unavailable. Feedback totals cannot be loaded right now.",
        )
    return FeedbackStatsResponse(db_available=True, **stats)


# --- Scan history & statistics (graceful fallback if MongoDB is offline) ---

@app.get("/history", response_model=HistoryResponse, tags=["History"])
async def get_scan_history(
    limit: int = Query(default=25, ge=1, le=100),
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> HistoryResponse:
    if not await db_manager.ping():
        return HistoryResponse(
            items=[],
            db_available=False,
            note="MongoDB is temporarily unavailable. Showing local browser history only.",
        )
    docs = await db_manager.get_history(user_id=user_id, limit=limit)
    return HistoryResponse(items=[HistoryItem(**d) for d in docs], db_available=True)


@app.delete("/history/{scan_id}", tags=["History"])
async def delete_scan_history_item(
    scan_id: str,
    user_id: Optional[str] = Depends(get_optional_user_id),
):
    if not await db_manager.ping():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is temporarily unavailable.",
        )
    deleted = await db_manager.delete_scan(scan_id=scan_id, user_id=user_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan record not found or not owned by the current user.",
        )
    return {"deleted": True, "scan_id": scan_id}


@app.delete("/history", tags=["History"])
async def clear_scan_history(
    user_id: Optional[str] = Depends(get_optional_user_id),
):
    if not await db_manager.ping():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is temporarily unavailable.",
        )
    deleted_count = await db_manager.clear_history(user_id=user_id)
    return {"deleted": True, "deleted_count": deleted_count}


@app.get("/stats", response_model=StatsResponse, tags=["Stats"])
async def get_detection_stats(
    user_id: Optional[str] = Depends(get_optional_user_id),
) -> StatsResponse:
    stats = await db_manager.get_stats(user_id=user_id)
    if stats is None:
        return StatsResponse(
            db_available=False,
            note="MongoDB is temporarily unavailable; statistics cannot be loaded right now.",
        )
    return StatsResponse(db_available=True, **stats)


# Serve built React frontend (single-service Render deployment) when present
FRONTEND_DIST_DIR = (PROJECT_ROOT / "frontend" / "dist").resolve()
if FRONTEND_DIST_DIR.is_dir():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        requested = (FRONTEND_DIST_DIR / full_path).resolve()
        if (
            full_path
            and str(requested).startswith(str(FRONTEND_DIST_DIR))
            and requested.is_file()
        ):
            return FileResponse(requested)
        return FileResponse(FRONTEND_DIST_DIR / "index.html")
