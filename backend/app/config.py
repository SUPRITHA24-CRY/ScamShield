"""Application configuration loaded from environment variables."""

import os
import secrets
from pathlib import Path
from typing import List

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except Exception:
    pass

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent

DEFAULT_MODEL_PATH = PROJECT_ROOT / "ml" / "artifacts" / "scamshield_model.joblib"

MODEL_PATH = Path(os.getenv("MODEL_PATH", str(DEFAULT_MODEL_PATH)))
if not MODEL_PATH.is_absolute():
    MODEL_PATH = (BACKEND_DIR / MODEL_PATH).resolve()

ALLOWED_ORIGINS: List[str] = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000",
    ).split(",")
    if origin.strip()
]

MAX_MESSAGE_LENGTH = int(os.getenv("MAX_MESSAGE_LENGTH", "5000"))
MAX_URL_LENGTH = int(os.getenv("MAX_URL_LENGTH", "2048"))

# MongoDB settings (loaded strictly from environment variables)
ENABLE_MONGO = os.getenv("ENABLE_MONGO", "true").strip().lower() in {"1", "true", "yes"}
MONGO_URI = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017").strip()
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "scamshield_ai").strip()
MONGO_TIMEOUT_MS = int(os.getenv("MONGO_TIMEOUT_MS", "2500"))

# Token signing secret (ephemeral fallback if unset for safe local dev)
SECRET_KEY = os.getenv("SECRET_KEY") or secrets.token_urlsafe(32)
TOKEN_TTL_SECONDS = int(os.getenv("TOKEN_TTL_SECONDS", "86400"))

