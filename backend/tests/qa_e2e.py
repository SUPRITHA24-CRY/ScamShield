"""End-to-end QA test suite for ScamShield AI.

Tests all 12 QA scenarios against a live FastAPI server URL (default http://127.0.0.1:8002),
plus security/privacy unit checks and ML artifact integrity.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Tuple

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import (  # noqa: E402
    create_access_token,
    decode_access_token,
    hash_password,
    redact_preview,
    verify_password,
)

BASE_URL = os.getenv("QA_BASE_URL", "http://127.0.0.1:8002").rstrip("/")

passed: List[str] = []
failed: List[Tuple[str, str]] = []


def record(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        passed.append(name)
        print(f"  [PASS] {name}")
    else:
        failed.append((name, detail))
        print(f"  [FAIL] {name} -> {detail}")


def http_json(method: str, path: str, body: Any = None, raw_body: bytes = None) -> Tuple[int, Any]:
    url = f"{BASE_URL}{path}"
    data = raw_body
    headers = {}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif raw_body is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def main() -> None:
    print("=== 0. HEALTH & ML ARTIFACT INTEGRITY ===")
    code, health = http_json("GET", "/health")
    record("GET /health returns 200 and model_loaded=True", code == 200 and health.get("model_loaded") is True, f"{code} {health}")

    metrics_path = PROJECT_ROOT / "ml" / "artifacts" / "metrics.json"
    model_path = PROJECT_ROOT / "ml" / "artifacts" / "scamshield_model.joblib"
    cm_path = PROJECT_ROOT / "ml" / "artifacts" / "confusion_matrices.png"
    record("ML model artifact exists", model_path.exists() and model_path.stat().st_size > 1000, str(model_path))
    record("ML metrics JSON exists and valid", metrics_path.exists(), str(metrics_path))
    record("Confusion matrix plot exists", cm_path.exists() and cm_path.stat().st_size > 1000, str(cm_path))
    if metrics_path.exists():
        m = json.loads(metrics_path.read_text(encoding="utf-8"))
        best = m.get("best_model")
        record("metrics.json contains real best_model and confusion_matrix", best in m.get("models", {}) and "confusion_matrix" in m["models"][best], f"best={best}")

    print("\n=== 1. NORMAL PERSONAL MESSAGES ===")
    for label, msg in [
        ("Normal lunch chat", "Hey, are we still meeting for lunch at 1pm tomorrow near the library?"),
        ("Normal family msg", "Mom called, she will reach home around 7 pm. Please keep dinner ready."),
    ]:
        code, r = http_json("POST", "/analyze", {"message": msg, "source": "whatsapp"})
        record(f"{label} classified Safe with low risk", code == 200 and r["classification"] == "Safe" and r["risk_score"] < 35, f"{code} {r.get('classification')} risk={r.get('risk_score')}")

    print("\n=== 2. BANKING SCAM MESSAGES ===")
    code, r = http_json("POST", "/analyze", {"message": "URGENT! Your HDFC bank account KYC is pending. Update your PAN card immediately or account blocked.", "source": "sms"})
    record("Banking scam flagged (Scam/Suspicious) + Banking fraud category", code == 200 and r["classification"] in {"Scam", "Suspicious"} and r["primary_category"] == "Banking fraud", f"{r}")

    print("\n=== 3. FAKE LOTTERY MESSAGES ===")
    code, r = http_json("POST", "/analyze", {"message": "Congratulations! You have won a lottery jackpot prize of £1000 cash. Call 09061701461 now to claim!", "source": "sms"})
    record("Fake lottery flagged Scam + Lottery scams category", code == 200 and r["classification"] == "Scam" and r["primary_category"] == "Lottery scams" and r["risk_score"] >= 80, f"{r}")

    print("\n=== 4. OTP THEFT MESSAGES & FALSE-POSITIVE GUARD ===")
    code, r = http_json("POST", "/analyze", {"message": "Alert! Please share your OTP immediately to prevent account suspension.", "source": "sms"})
    record("OTP theft flagged + OTP theft category", code == 200 and r["classification"] in {"Scam", "Suspicious"} and r["primary_category"] == "OTP theft", f"{r}")

    code, r = http_json("POST", "/analyze", {"message": "Your OTP for login is 482910. Please do not share it with anyone.", "source": "sms"})
    record("Legit OTP reminder NOT flagged as OTP theft", code == 200 and r["primary_category"] != "OTP theft" and r["classification"] == "Safe", f"{r}")

    print("\n=== 5. FAKE JOB OFFERS ===")
    code, r = http_json("POST", "/analyze", {"message": "Work from home part-time job! Earn daily Rs 3000 with no experience required. Telegram HR now!", "source": "whatsapp"})
    record("Fake job offer flagged + Job scams category", code == 200 and r["classification"] in {"Scam", "Suspicious"} and r["primary_category"] == "Job scams", f"{r}")

    print("\n=== 6. PHISHING LINKS (EMBEDDED + /analyze-url) ===")
    for u, expected_high in [
        ("http://paypa1.com/login", True),
        ("http://hdfcbank-kyc-update.xyz/otp", True),
        ("https://bit.ly/free-prize-claim", False),  # Suspicious (Medium)
        ("http://192.168.1.1/bank/login", True),
        ("https://google.com@evil.xyz/signin", True),
        ("javascript:alert(1)", True),
    ]:
        code, r = http_json("POST", "/analyze-url", {"url": u})
        ok = code == 200 and (r["risk_score"] >= 60 if expected_high else r["risk_score"] >= 25) and r["analyzed_offline"] is True
        record(f"URL check '{u}' offline risk={r.get('risk_score')}", ok, f"{code} {r}")

    code, r = http_json("POST", "/analyze-url", {"url": "https://paypal.com"})
    record("Legit URL https://paypal.com is likely legitimate (no false lookalike)", code == 200 and r["classification"] == "Likely Legitimate" and "lookalike_domain" not in r["indicators"], f"{r}")

    print("\n=== 7. EMPTY & WHITESPACE INPUTS ===")
    for label, payload in [("Empty string", {"message": ""}), ("Whitespace only", {"message": "   \n\t  "})]:
        code, r = http_json("POST", "/analyze", payload)
        record(f"{label} rejected with 422", code == 422, f"{code} {r}")

    print("\n=== 8. VERY LONG MESSAGES ===")
    msg_5000 = "Hello friend! " * 357 + "ok"  # 5000 chars
    assert len(msg_5000) == 5000
    code, r = http_json("POST", "/analyze", {"message": msg_5000})
    record("5000-char boundary message accepted (200)", code == 200, f"{code} {r}")

    msg_5001 = "a" * 5001
    code, r = http_json("POST", "/analyze", {"message": msg_5001})
    record("5001-char message rejected with 422 (no raw echo)", code == 422 and "aaaa" not in str(r), f"{code}")

    print("\n=== 9. MULTILINGUAL MESSAGES ===")
    code, r = http_json("POST", "/analyze", {"message": "चेतावनी: आपका बैंक खाता बंद हो जाएगा। तुरंत अपना ओटीपी भेजें और केवाईसी अपडेट करें।"})
    record("Hindi scam detected honestly (ml_prob=None)", code == 200 and r["detected_language"]["code"] == "hi" and r["classification"] == "Scam" and r["scam_probability"] is None, f"{r}")

    code, r = http_json("POST", "/analyze", {"message": "ಅಭಿನಂದನೆಗಳು! ನೀವು ಲಾಟರಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಾ. ತಕ್ಷಣವೇ ನಿಮ್ಮ ಒಟಿಪಿ ಕಳುಹಿಸಿ."})
    record("Kannada scam detected honestly (ml_prob=None)", code == 200 and r["detected_language"]["code"] == "kn" and r["classification"] == "Scam" and r["scam_probability"] is None, f"{r}")

    code, r = http_json("POST", "/analyze", {"message": "Aapka bank khata band ho jayega, turant otp bhejo"})
    record("Romanized Hindi (Hinglish) detected", code == 200 and r["detected_language"]["code"] == "hi-latn" and r["classification"] == "Scam", f"{r}")

    code, r = http_json("POST", "/analyze", {"message": "Nimma khate bandagide, taksanave otp kalisi"})
    record("Romanized Kannada (Kanglish) detected", code == 200 and r["detected_language"]["code"] == "kn-latn" and r["classification"] == "Scam", f"{r}")

    code, r = http_json("POST", "/analyze", {"message": "مرحبا كيف حالك اليوم"})
    record("Unsupported script (Arabic) honestly flagged Unsupported", code == 200 and r["classification"] == "Unsupported" and r["confidence_score"] is None, f"{r}")

    print("\n=== 10. INVALID URLS ===")
    for label, u in [
        ("Empty URL", ""),
        ("Whitespace in URL", "https://bad url.com/test"),
        ("Too short URL", "ab"),
        ("Too long URL (>2048)", "https://example.com/" + "a" * 2040),
    ]:
        code, r = http_json("POST", "/analyze-url", {"url": u})
        record(f"{label} rejected with 422", code == 422, f"{code} {r}")

    print("\n=== 11. BACKEND ERROR HANDLING ===")
    code, _ = http_json("POST", "/analyze", raw_body=b"{not valid json")
    record("Malformed JSON returns 422 cleanly", code == 422, f"code={code}")
    code, _ = http_json("POST", "/analyze", body={})
    record("Missing required field returns 422 cleanly", code == 422, f"code={code}")

    print("\n=== 12. MONGODB CONNECTION FAILURE FALLBACK ===")
    record("Health reports database_connected=False gracefully", health.get("database_connected") is False, f"{health}")
    code, r = http_json("GET", "/history")
    record("GET /history falls back cleanly (200, db_available=False)", code == 200 and r.get("db_available") is False, f"{code} {r}")
    code, r = http_json("GET", "/stats")
    record("GET /stats falls back cleanly (200, db_available=False)", code == 200 and r.get("db_available") is False, f"{code} {r}")
    code, _ = http_json("DELETE", "/history")
    record("DELETE /history returns 503 when DB down", code == 503, f"code={code}")
    code, _ = http_json("POST", "/auth/login", {"email": "test@example.com", "password": "password123"})
    record("POST /auth/login returns 503 when DB down", code == 503, f"code={code}")

    print("\n=== 13. SECURITY & PRIVACY UNIT CHECKS ===")
    pw = "SuperSecret#2026"
    hashed = hash_password(pw)
    record("Password hashed with scrypt (not plaintext)", hashed.startswith("scrypt$") and pw not in hashed, hashed)
    record("verify_password accepts correct password", verify_password(pw, hashed) is True)
    record("verify_password rejects wrong password", verify_password("WrongPassword", hashed) is False)

    red = redact_preview("Your OTP is 482910 and phone is 9876543210 email john@doe.com")
    record("redact_preview masks OTP, phone, and email", "482910" not in red and "9876543210" not in red and "john@doe.com" not in red, red)

    tok = create_access_token("user123", "u@example.com")
    decoded = decode_access_token(tok)
    record("Signed token verifies cleanly", decoded is not None and decoded.get("sub") == "user123")
    record("Tampered token rejected", decode_access_token(tok[:-1] + ("0" if tok[-1] != "0" else "1")) is None)

    print(f"\n==========================================")
    print(f"QA SUMMARY: {len(passed)} PASSED | {len(failed)} FAILED")
    print(f"==========================================")
    if failed:
        for name, detail in failed:
            print(f"  FAILED: {name} -> {detail}")
        sys.exit(1)


if __name__ == "__main__":
    main()
