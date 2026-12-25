"""Verification suite for ScamShield AI v2.0 advanced features.

Tests:
- All 8 scam categories
- Multilingual support (English, Hindi, Kannada) + honest unsupported language detection
- Offline URL lookalike / typosquatting, shortener, and benign domain checks
- Legitimate OTP reminder false-positive check
- Separate risk_score and confidence_score fields
"""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.ml_service import ml_service  # noqa: E402
from app.services.url_analyzer import analyze_url  # noqa: E402


def main() -> None:
    ml_service.load()

    cases = [
        ("Banking fraud", "Your HDFC bank account KYC is pending. Update your PAN card immediately.", "Banking fraud"),
        ("UPI fraud", "Scan this QR code and enter your UPI PIN to receive Rs 2000 cashback on PhonePe.", "UPI fraud"),
        ("OTP theft", "Please share your OTP immediately to avoid permanent block.", "OTP theft"),
        ("Phishing", "Unusual login attempt detected. Click here to verify your account and reset your password.", "Phishing"),
        ("Job scams", "Work from home part-time job! Earn daily Rs 3000 with no experience needed.", "Job scams"),
        ("Lottery scams", "Congratulations! You have won a lottery jackpot prize of Rs 25 lakh.", "Lottery scams"),
        ("Investment scams", "Join our VIP crypto trading group for guaranteed returns and double your money.", "Investment scams"),
        ("Delivery scams", "India Post: Your parcel delivery failed due to incomplete address. Reschedule your delivery.", "Delivery scams"),
        ("Hindi OTP+Bank", "चेतावनी: आपका बैंक खाता बंद हो जाएगा। तुरंत अपना ओटीपी भेजें और केवाईसी अपडेट करें।", "Banking fraud"),
        ("Kannada Lottery+OTP", "ಅಭಿನಂದನೆಗಳು! ನೀವು ಲಾಟರಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಾ. ತಕ್ಷಣವೇ ನಿಮ್ಮ ಒಟಿಪಿ ಕಳುಹಿಸಿ.", "Lottery scams"),
        ("Unsupported (Arabic)", "مرحبا كيف حالك اليوم", "None detected"),
        ("Legit OTP reminder", "Your OTP for login is 482910. Please do not share it with anyone.", "None detected"),
        ("Normal English", "Hey, are we still meeting for lunch at 1pm tomorrow?", "None detected"),
    ]

    print("=== MESSAGE & MULTILINGUAL TESTS ===")
    all_passed = True
    for name, msg, expected_cat in cases:
        r = ml_service.analyze(msg)
        lang_code = r["detected_language"]["code"]
        cat = r["primary_category"]
        cat_ok = (cat == expected_cat) or (expected_cat in r["secondary_categories"])
        if not cat_ok:
            all_passed = False
        status = "PASS" if cat_ok else f"CHECK (expected {expected_cat})"
        print(
            f"[{status:4s}] {name:21s} | lang={lang_code:11s} | class={r['classification']:11s} | "
            f"cat={cat:16s} | risk={r['risk_score']:3d} | conf={str(r['confidence_score']):>5s} | "
            f"ml_prob={str(r['scam_probability']):>6s}"
        )

    print("\n=== URL LOOKALIKE & SHORTENER TESTS (OFFLINE) ===")
    url_cases = [
        ("http://paypa1.com/login", True),
        ("http://hdfcbank-kyc-update.xyz/otp", True),
        ("https://bit.ly/free-prize", True),
        ("https://paypal.com", False),
    ]
    for u, should_flag in url_cases:
        r = analyze_url(u)
        flagged = r["risk_score"] >= 25
        ok = flagged == should_flag
        if not ok:
            all_passed = False
        print(
            f"[{'PASS' if ok else 'FAIL'}] {u:38s} | class={r['classification']:10s} | "
            f"risk={r['risk_score']:3d} | flags={r['indicators']}"
        )

    print("\nALL CHECKS PASSED!" if all_passed else "\nSOME CHECKS NEED REVIEW.")
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
