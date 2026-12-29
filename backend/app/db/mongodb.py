"""Async MongoDB integration with graceful degradation when DB is unavailable.

Collections:
- users: Minimal account records (email, display_name, scrypt password_hash, timestamps).
- scan_history: Redacted scan previews, SHA-256 hash, verdicts, scores, categories, timestamps.
- detection_stats: Atomic counters for global and per-user detection statistics.
- feedback: Verdict corrections without storing raw message or URL content.
"""

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from bson import ObjectId
from bson.errors import InvalidId

from app.config import ENABLE_MONGO, MONGO_DB_NAME, MONGO_TIMEOUT_MS, MONGO_URI
from app.core.security import full_sha256, redact_preview

logger = logging.getLogger("scamshield.db")

try:
    from motor.motor_asyncio import AsyncIOMotorClient
    MOTOR_INSTALLED = True
except ImportError:
    AsyncIOMotorClient = None  # type: ignore
    MOTOR_INSTALLED = False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _serialize_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(doc)
    if "_id" in out:
        out["id"] = str(out.pop("_id"))
    for k, v in list(out.items()):
        if isinstance(v, datetime):
            out[k] = v.isoformat()
    return out


class MongoDBManager:
    def __init__(self, retry_cooldown_seconds: float = 30.0) -> None:
        self.client: Optional[Any] = None
        self.db: Optional[Any] = None
        self.connected: bool = False
        self._retry_cooldown = retry_cooldown_seconds
        self._last_failed_at: float = 0.0

    async def connect(self) -> bool:
        if not ENABLE_MONGO:
            logger.info("MongoDB disabled via ENABLE_MONGO=false; running in stateless mode.")
            self.connected = False
            return False

        if not MOTOR_INSTALLED:
            logger.warning("motor package not installed; MongoDB integration disabled.")
            self.connected = False
            return False

        try:
            self.client = AsyncIOMotorClient(
                MONGO_URI,
                serverSelectionTimeoutMS=MONGO_TIMEOUT_MS,
                connectTimeoutMS=MONGO_TIMEOUT_MS,
                socketTimeoutMS=MONGO_TIMEOUT_MS,
            )
            self.db = self.client[MONGO_DB_NAME]
            # Verify connectivity immediately
            await self.client.admin.command("ping")

            # Ensure indexes
            await self.db["users"].create_index("email", unique=True)
            await self.db["scan_history"].create_index([("user_id", 1), ("created_at", -1)])
            await self.db["scan_history"].create_index([("created_at", -1)])
            await self.db["feedback"].create_index([("created_at", -1)])
            self.connected = True
            self._last_failed_at = 0.0
            logger.info("Connected to MongoDB database: %s", MONGO_DB_NAME)
            return True
        except Exception as exc:
            logger.warning(
                "MongoDB unavailable (%s); ScamShield AI will continue without persistence.",
                type(exc).__name__,
            )
            self.connected = False
            self._last_failed_at = time.monotonic()
            return False

    async def close(self) -> None:
        if self.client is not None:
            self.client.close()
        self.connected = False

    async def ping(self) -> bool:
        if self.client is None or not ENABLE_MONGO or not MOTOR_INSTALLED:
            self.connected = False
            return False
        # Circuit-breaker cooldown: avoid stalling every request when MongoDB is down
        if not self.connected and (time.monotonic() - self._last_failed_at) < self._retry_cooldown:
            return False
        try:
            await self.client.admin.command("ping")
            self.connected = True
            self._last_failed_at = 0.0
            return True
        except Exception:
            self.connected = False
            self._last_failed_at = time.monotonic()
            return False

    @property
    def users(self):
        return self.db["users"] if self.db is not None else None

    @property
    def scan_history(self):
        return self.db["scan_history"] if self.db is not None else None

    @property
    def detection_stats(self):
        return self.db["detection_stats"] if self.db is not None else None

    @property
    def feedback(self):
        return self.db["feedback"] if self.db is not None else None

    async def save_feedback(
        self,
        payload: Dict[str, Any],
        user_id: Optional[str] = None,
    ) -> bool:
        if not await self.ping():
            return False

        try:
            await self.feedback.insert_one({
                **payload,
                "user_id": user_id,
                "created_at": _utc_now(),
            })
            return True
        except Exception as exc:
            logger.warning("Failed to persist feedback in MongoDB: %s", type(exc).__name__)
            self.connected = False
            return False

    async def get_feedback_stats(
        self,
        user_id: Optional[str] = None,
    ) -> Optional[Dict[str, int]]:
        if not await self.ping():
            return None

        query: Dict[str, Any] = {"user_id": user_id} if user_id else {"user_id": None}
        try:
            rows = await self.feedback.aggregate([
                {"$match": query},
                {"$group": {
                    "_id": None,
                    "total_feedback": {"$sum": 1},
                    "helpful_count": {"$sum": {"$cond": ["$helpful", 1, 0]}},
                    "correction_count": {"$sum": {"$cond": ["$helpful", 0, 1]}},
                    "corrected_to_scam": {
                        "$sum": {"$cond": [
                            {"$and": [
                                {"$eq": ["$helpful", False]},
                                {"$eq": ["$user_correction", "scam"]},
                            ]},
                            1,
                            0,
                        ]}
                    },
                    "corrected_to_safe": {
                        "$sum": {"$cond": [
                            {"$and": [
                                {"$eq": ["$helpful", False]},
                                {"$eq": ["$user_correction", "safe"]},
                            ]},
                            1,
                            0,
                        ]}
                    },
                }},
            ]).to_list(length=1)
            if not rows:
                return {
                    "total_feedback": 0,
                    "helpful_count": 0,
                    "correction_count": 0,
                    "corrected_to_scam": 0,
                    "corrected_to_safe": 0,
                }
            return {key: int(rows[0].get(key, 0)) for key in (
                "total_feedback",
                "helpful_count",
                "correction_count",
                "corrected_to_scam",
                "corrected_to_safe",
            )}
        except Exception as exc:
            logger.warning("Failed to fetch feedback statistics: %s", type(exc).__name__)
            self.connected = False
            return None

    async def save_scan(
        self,
        raw_input: str,
        result: Dict[str, Any],
        scan_type: str = "message",
        source: str = "other",
        user_id: Optional[str] = None,
    ) -> Optional[str]:
        """Save minimal, redacted scan metadata and atomically increment detection_stats."""
        if not await self.ping():
            return None

        try:
            now = _utc_now()
            doc = {
                "user_id": user_id,
                "type": scan_type,
                "source": source,
                "content_hash": full_sha256(raw_input),
                "preview": redact_preview(raw_input, max_len=120),
                "classification": result.get("classification", "Unknown"),
                "risk_score": int(result.get("risk_score", 0)),
                "risk_level": result.get("risk_level", "Low"),
                "confidence_score": result.get("confidence_score"),
                "primary_category": result.get("primary_category", "None detected"),
                "detected_language": (result.get("detected_language") or {}).get("code"),
                "analysis_method": result.get("analysis_method"),
                "model_name": result.get("model_name"),
                "created_at": now,
            }
            inserted = await self.scan_history.insert_one(doc)

            # Update global and (if logged in) per-user statistics atomically
            cls_lower = str(doc["classification"]).lower()
            inc_fields: Dict[str, int] = {"total_scans": 1}
            if cls_lower in {"scam", "high risk"}:
                inc_fields["scam_count"] = 1
            elif cls_lower == "suspicious":
                inc_fields["suspicious_count"] = 1
            elif cls_lower in {"safe", "low risk"}:
                inc_fields["safe_count"] = 1

            cat = doc["primary_category"]
            if cat and cat != "None detected":
                safe_cat_key = cat.lower().replace(" ", "_")
                inc_fields[f"by_category.{safe_cat_key}"] = 1

            lang = doc["detected_language"]
            if lang:
                inc_fields[f"by_language.{lang}"] = 1

            stat_targets = ["global"]
            if user_id:
                stat_targets.append(f"user:{user_id}")

            for stat_id in stat_targets:
                await self.detection_stats.update_one(
                    {"_id": stat_id},
                    {"$inc": inc_fields, "$set": {"updated_at": now}},
                    upsert=True,
                )

            return str(inserted.inserted_id)
        except Exception as exc:
            logger.warning("Failed to persist scan in MongoDB: %s", type(exc).__name__)
            self.connected = False
            return None

    async def get_history(
        self,
        user_id: Optional[str] = None,
        limit: int = 25,
    ) -> List[Dict[str, Any]]:
        if not await self.ping():
            return []

        try:
            query: Dict[str, Any] = {"user_id": user_id} if user_id else {"user_id": None}
            cursor = self.scan_history.find(query).sort("created_at", -1).limit(max(1, min(100, limit)))
            docs = await cursor.to_list(length=limit)
            return [_serialize_doc(d) for d in docs]
        except Exception as exc:
            logger.warning("Failed to fetch history from MongoDB: %s", type(exc).__name__)
            self.connected = False
            return []

    async def delete_scan(self, scan_id: str, user_id: Optional[str] = None) -> bool:
        if not await self.ping():
            return False
        try:
            oid = ObjectId(scan_id)
        except (InvalidId, TypeError):
            return False

        try:
            query: Dict[str, Any] = {"_id": oid, "user_id": user_id if user_id else None}
            res = await self.scan_history.delete_one(query)
            return res.deleted_count > 0
        except Exception as exc:
            logger.warning("Failed to delete scan from MongoDB: %s", type(exc).__name__)
            self.connected = False
            return False

    async def clear_history(self, user_id: Optional[str] = None) -> int:
        if not await self.ping():
            return 0
        try:
            query: Dict[str, Any] = {"user_id": user_id if user_id else None}
            res = await self.scan_history.delete_many(query)
            return int(res.deleted_count)
        except Exception as exc:
            logger.warning("Failed to clear history in MongoDB: %s", type(exc).__name__)
            self.connected = False
            return 0

    async def get_stats(self, user_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        if not await self.ping():
            return None
        try:
            stat_id = f"user:{user_id}" if user_id else "global"
            doc = await self.detection_stats.find_one({"_id": stat_id})
            if not doc:
                return {
                    "scope": "user" if user_id else "global",
                    "total_scans": 0,
                    "scam_count": 0,
                    "suspicious_count": 0,
                    "safe_count": 0,
                    "by_category": {},
                    "by_language": {},
                    "updated_at": None,
                }
            serialized = _serialize_doc(doc)
            serialized["scope"] = "user" if user_id else "global"
            serialized.pop("id", None)
            return serialized
        except Exception as exc:
            logger.warning("Failed to fetch stats from MongoDB: %s", type(exc).__name__)
            self.connected = False
            return None


db_manager = MongoDBManager()
