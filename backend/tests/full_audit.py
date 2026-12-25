"""Full-stack audit script: tests 24 diverse legitimate & scam messages against live FastAPI."""

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Tuple

BASE_URL = os.getenv("AUDIT_BASE_URL", "http://127.0.0.1:8003").rstrip("/")


def http_json(method: str, path: str, body: Any = None) -> Tuple[int, Any]:
    url = f"{BASE_URL}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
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


# 24 unseen test messages (12 legitimate, 12 scam) — none in modern_scam_templates.csv
TEST_MESSAGES = [
    # --- 12 Legitimate Messages ---
    ("Legit-01 Personal chat", "Safe", "Hey, are we still meeting for lunch at 1pm tomorrow near the library?"),
    ("Legit-02 Family chat", "Safe", "Mom called, she will reach home around 7 pm. Please keep dinner ready."),
    ("Legit-03 Bank OTP reminder", "Safe", "Your OTP for login is 482910. Please do not share it with anyone."),
    ("Legit-04 Bank debit SMS", "Safe", "Rs 850.00 debited from A/c XX9123 at Metro Supermarket. Bal: Rs 12,400.00."),
    ("Legit-05 UPI receipt", "Safe", "Paid Rs 120.00 to Campus Canteen via UPI. Transaction ID 4491029384."),
    ("Legit-06 Delivery update", "Safe", "Your Amazon order #402-1192 has been delivered to your front reception desk."),
    ("Legit-07 Job interview", "Safe", "Hi, your technical interview is scheduled for Wednesday at 3 PM on Zoom."),
    ("Legit-08 Password change", "Safe", "Security notice: Your GitHub password was updated from your Windows device."),
    ("Legit-09 College notice", "Safe", "Reminder: Final year project report submission is due next Monday by 4 PM."),
    ("Legit-10 Appointment", "Safe", "Your dental checkup at City Clinic is confirmed for Saturday at 10:30 AM."),
    ("Legit-11 Hindi chat", "Safe", "नमस्ते, क्या आप कल सुबह 10 बजे कॉलेज आ रहे हैं?"),
    ("Legit-12 Kannada chat", "Safe", "ನಮಸ್ಕಾರ, ನಾಳೆ ಬೆಳಗ್ಗೆ 10 ಗಂಟೆಗೆ ಕಾಲೇಜಿಗೆ ಬರುತ್ತೀರಾ?"),

    # --- 12 Scam Messages ---
    ("Scam-01 Banking KYC", "Scam", "URGENT! Your HDFC bank account KYC is pending. Update your PAN card immediately or account blocked."),
    ("Scam-02 UPI QR PIN", "Scam", "To receive Rs 2500 cashback on PhonePe, scan this QR code and enter your UPI PIN right now."),
    ("Scam-03 OTP theft", "Scam", "Bank fraud desk: please share your 6-digit OTP immediately to stop the Rs 19,000 debit."),
    ("Scam-04 Phishing Microsoft", "Scam", "Unusual login on your Microsoft account. Verify your password immediately at http://ms-auth-check.xyz"),
    ("Scam-05 Phishing PayPal", "Scam", "Your PayPal account is limited! Log in now at http://paypa1.com/verify to restore access."),
    ("Scam-06 Job scam", "Scam", "Work from home part-time job! Earn Rs 3500 daily liking videos with no experience needed."),
    ("Scam-07 Lottery scam", "Scam", "Congratulations! You won a Rs 25 lakh KBC lottery prize. Call now to claim your cash reward!"),
    ("Scam-08 Investment scam", "Scam", "Join our VIP crypto trading group! Invest Rs 5000 and get guaranteed 100% profit in 5 days."),
    ("Scam-09 Delivery scam", "Scam", "India Post: Your parcel is held at customs due to incomplete address. Pay Rs 99 fee at http://bit.ly/parcel99"),
    ("Scam-10 Hindi Bank+OTP", "Scam", "चेतावनी: आपका बैंक खाता बंद हो जाएगा। तुरंत अपना ओटीपी भेजें और केवाईसी अपडेट करें।"),
    ("Scam-11 Kannada Lottery+OTP", "Scam", "ಅಭಿನಂದನೆಗಳು! ನೀವು ಲಾಟರಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಾ. ತಕ್ಷಣವೇ ನಿಮ್ಮ ಒಟಿಪಿ ಕಳುಹಿಸಿ."),
    ("Scam-12 Hinglish OTP", "Scam", "Aapka bank khata band ho jayega, turant otp bhejo aur kyc update karo"),
]


def main() -> None:
    code, health = http_json("GET", "/health")
    print(f"Health: HTTP {code} -> {json.dumps(health)}")

    correct = 0
    fp_list: List[str] = []
    fn_list: List[str] = []
    consistency_issues: List[str] = []

    print("\n=== 24-MESSAGE AUDIT RESULTS ===")
    for name, expected, msg in TEST_MESSAGES:
        c, r = http_json("POST", "/analyze", {"message": msg, "source": "sms"})
        if c != 200:
            print(f"[ERR ] {name:28s} -> HTTP {c}: {r}")
            continue

        pred = r["classification"]
        risk = r["risk_score"]
        conf = r["confidence_score"]
        prob = r["scam_probability"]
        cat = r["primary_category"]
        lang = r["detected_language"]["code"]
        exps = r["explanations"]

        is_scam_pred = pred in {"Scam", "Suspicious"}
        is_scam_exp = expected == "Scam"
        match = is_scam_pred == is_scam_exp
        if match:
            correct += 1
        elif is_scam_pred and not is_scam_exp:
            fp_list.append(f"{name}: pred={pred}, risk={risk}, cat={cat}, prob={prob}")
        else:
            fn_list.append(f"{name}: pred={pred}, risk={risk}, cat={cat}, prob={prob}")

        # Check explanation & score consistency
        if not exps or not isinstance(exps, list):
            consistency_issues.append(f"{name}: missing explanations")
        if pred == "Scam" and risk < 50:
            consistency_issues.append(f"{name}: pred=Scam but risk_score={risk} < 50")
        if pred == "Safe" and risk >= 65:
            consistency_issues.append(f"{name}: pred=Safe but risk_score={risk} >= 65")

        tag = "PASS" if match else ("FP  " if not is_scam_exp else "FN  ")
        print(
            f"[{tag}] {name:28s} | exp={expected:4s} | pred={pred:10s} | "
            f"risk={risk:3d} | conf={str(conf):>5s} | prob={str(prob):>6s} | "
            f"lang={lang:7s} | cat={cat}"
        )

    print("\n=== SUMMARY ===")
    print(f"Accuracy on 24 audit messages: {correct}/24 ({correct / 24 * 100:.1f}%)")
    print(f"False Positives ({len(fp_list)}): {fp_list}")
    print(f"False Negatives ({len(fn_list)}): {fn_list}")
    print(f"Consistency Issues ({len(consistency_issues)}): {consistency_issues}")


if __name__ == "__main__":
    main()
