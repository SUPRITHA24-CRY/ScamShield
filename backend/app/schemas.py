"""Pydantic request and response schemas for ScamShield AI API."""

from typing import List, Optional
from pydantic import BaseModel, Field, field_validator

from app.config import MAX_MESSAGE_LENGTH, MAX_URL_LENGTH


class WarningIndicator(BaseModel):
    code: str
    label: str
    severity: str = Field(..., description="low, medium, or high")
    risk_points: int = Field(default=0, ge=0, description="Points this indicator contributes to the risk score.")
    detail: str


class LanguageInfo(BaseModel):
    code: str
    label: str
    supported: bool
    script: str


class AnalyzeRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=MAX_MESSAGE_LENGTH,
        description="SMS, WhatsApp, or other text message to analyze for scam indicators.",
    )
    source: Optional[str] = Field(
        default="other",
        description="Optional message source (sms, whatsapp, email, other).",
    )

    @field_validator("message")
    @classmethod
    def reject_blank_message(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Message cannot be empty or whitespace only.")
        return stripped

    @field_validator("source")
    @classmethod
    def normalize_source(cls, value: Optional[str]) -> str:
        allowed = {"sms", "whatsapp", "email", "other"}
        if not value:
            return "other"
        normalized = value.strip().lower()
        return normalized if normalized in allowed else "other"


class URLAnalysisRequest(BaseModel):
    url: str = Field(
        ...,
        min_length=3,
        max_length=MAX_URL_LENGTH,
        description="URL string to inspect lexically without visiting or fetching it.",
    )

    @field_validator("url")
    @classmethod
    def reject_blank_url(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("URL cannot be empty or whitespace only.")
        if any(ch.isspace() for ch in stripped):
            raise ValueError("URL cannot contain whitespace characters.")
        return stripped


class URLAnalysisResponse(BaseModel):
    scan_id: Optional[str] = None
    saved_to_db: bool = False
    domain: str
    hostname: str
    subdomain: str
    registered_domain: str
    public_suffix: str
    scheme: str
    trusted_domain: bool
    classification: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: str
    indicators: List[str]
    warning_indicators: List[WarningIndicator] = Field(default_factory=list)
    explanations: List[str]
    analyzed_offline: bool = True
    safety_disclaimer: str


class AnalyzeResponse(BaseModel):
    scan_id: Optional[str] = None
    saved_to_db: bool = False
    classification: str
    risk_score: int = Field(..., ge=0, le=100, description="Combined risk score (0-100).")
    risk_level: str
    confidence_score: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=100.0,
        description="Model/rule confidence percentage (0-100), distinct from risk_score.",
    )
    scam_probability: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Estimated ML probability of Scam (English ML model only; null for non-English heuristic mode).",
    )
    model_confidence: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Probability assigned to the predicted class (0.0-1.0).",
    )
    primary_category: str
    secondary_categories: List[str] = Field(default_factory=list)
    category_probabilities: dict = Field(
        default_factory=dict,
        description="Per-category probabilities from the trained 8-category ML classifier (English Scam predictions).",
    )
    detected_language: LanguageInfo
    analysis_method: str
    language_support_note: str
    suspicious_keywords: List[str]
    warning_indicators: List[WarningIndicator] = Field(default_factory=list)
    explanations: List[str]
    urls_detected: List[URLAnalysisResponse]
    reality_checks: List[dict] = Field(default_factory=list)
    extracted_phones: List[dict] = Field(default_factory=list)
    official_helplines: List[dict] = Field(default_factory=list)
    model_name: str
    safety_disclaimer: str


class HealthResponse(BaseModel):
    status: str
    model_loaded: bool
    model_name: Optional[str] = None
    database_connected: bool = False
    supported_languages: List[str] = Field(default_factory=lambda: ["English", "Hindi", "Kannada"])
    version: str = "2.1.0"


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: Optional[str] = Field(default=None, max_length=60)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        email = value.strip().lower()
        if "@" not in email or "." not in email.split("@")[-1]:
            raise ValueError("Please provide a valid email address.")
        return email


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: str
    email: str
    display_name: Optional[str] = None


class HistoryItem(BaseModel):
    id: str
    type: str
    source: str
    preview: str
    classification: str
    risk_score: int
    risk_level: str
    confidence_score: Optional[float] = None
    primary_category: Optional[str] = None
    detected_language: Optional[str] = None
    analysis_method: Optional[str] = None
    model_name: Optional[str] = None
    created_at: str


class HistoryResponse(BaseModel):
    items: List[HistoryItem] = Field(default_factory=list)
    db_available: bool
    note: Optional[str] = None


class StatsResponse(BaseModel):
    db_available: bool
    scope: str = "global"
    total_scans: int = 0
    scam_count: int = 0
    suspicious_count: int = 0
    safe_count: int = 0
    by_category: dict = Field(default_factory=dict)
    by_language: dict = Field(default_factory=dict)
    updated_at: Optional[str] = None
    note: Optional[str] = None


class FeedbackStatsResponse(BaseModel):
    db_available: bool
    total_feedback: int = 0
    helpful_count: int = 0
    correction_count: int = 0
    corrected_to_scam: int = 0
    corrected_to_safe: int = 0
    note: Optional[str] = None


class FeedbackRequest(BaseModel):
    scan_id: Optional[str] = Field(default=None, max_length=64)
    scan_type: str = Field(default="message", max_length=20)
    predicted_classification: str = Field(..., min_length=1, max_length=50)
    user_correction: str = Field(..., min_length=1, max_length=20)
    helpful: bool
    risk_score: int = Field(..., ge=0, le=100)
    primary_category: Optional[str] = Field(default=None, max_length=80)
    detected_language: Optional[str] = Field(default=None, max_length=20)

    @field_validator("scan_type")
    @classmethod
    def normalize_scan_type(cls, value: str) -> str:
        return value if value in {"message", "url"} else "other"

    @field_validator("user_correction")
    @classmethod
    def normalize_correction(cls, value: str) -> str:
        normalized = value.strip().lower()
        return normalized if normalized in {"scam", "safe", "unsure"} else "unsure"

class FeedbackResponse(BaseModel):
    received: bool = True
    saved_to_db: bool = False
