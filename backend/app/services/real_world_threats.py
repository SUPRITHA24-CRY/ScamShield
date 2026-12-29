"""Real-world threat detectors: Digital Arrest, Malicious APKs, and Fake Helplines."""

import re
from typing import Any, Dict, List

# Strong Digital Arrest / law-enforcement impersonation signals
DIGITAL_ARREST_STRONG = [
    r"\bdigital\s+arrest\b",
    r"\bvirtual\s+arrest\b",
    r"\bhouse\s+arrest\s+on\s+video\b",
    r"\bstay\s+on\s+(?:the\s+)?(?:skype|whatsapp|video|zoom)\s+call\b",
    r"\bdo\s+not\s+(?:disconnect|hang\s+up|leave)\s+(?:the\s+)?(?:video\s+)?call\b",
    r"\barrest\s+warrant\s+(?:has\s+been\s+)?issued\b",
    r"\b(?:narcotics|drugs|contraband|mdma|passports?)\s+(?:was\s+|were\s+)?(?:found|seized|detected)\b",
    r"\blinked\s+to\s+(?:your\s+)?(?:aadhaar|aadhar|pan)\b",
    r"\btransfer\s+(?:money|funds|amount)\s+(?:for\s+|to\s+)?(?:rbi\s+|government\s+)?(?:verification|safe\s+account|custody)\b",
]

DIGITAL_ARREST_SUPPORTING = [
    r"\b(?:cbi|ncb|ed|enforcement\s+directorate|cyber\s+cell|crime\s+branch|supreme\s+court|mumbai\s+police|delhi\s+police|customs\s+officer)\b",
    r"\b(?:fedex|dhl|bluedart|courier)\b",
    r"\b(?:money\s+laundering|hawala|terror\s+funding|illegal\s+parcel|seized\s+parcel)\b",
    r"\b(?:skype|whatsapp\s+video|video\s+interrogation|recording\s+statement)\b",
    r"\b(?:trai|telecom\s+department)\b.{0,40}\b(?:sim|number|mobile)\b.{0,30}\b(?:block|disconnect|suspend)",
    r"\b(?:non[- ]bailable\s+warrant|court\s+summons|fir\s+registered)\b",
]

# Malicious APK / remote-access app signals
APK_FILE_RE = re.compile(r"\b([a-z0-9][a-z0-9._-]{1,60}\.apk)\b", re.IGNORECASE)

REMOTE_ACCESS_APPS = [
    "anydesk",
    "teamviewer",
    "quicksupport",
    "rustdesk",
    "airdroid",
    "splashtop",
    "supremo",
    "hopto",
]

APK_LURE_TERMS = [
    r"\bdownload\s+(?:the\s+|this\s+)?(?:app|apk|file)\b",
    r"\binstall\s+(?:the\s+|this\s+)?(?:apk|app|update)\b",
    r"\bunknown\s+sources\b",
    r"\b(?:wedding|marriage|shaadi)\s+(?:card|invite|invitation)\b",
    r"\b(?:e[- ]?challan|traffic\s+challan|rto\s+challan|parivahan)\b",
    r"\b(?:electricity|power|bescom|msedcl|tata\s+power)\s+(?:bill|update|disconnect|cut)\b",
    r"\b(?:screen\s*share|share\s+your\s+screen)\b",
]

# 4. Telegram / WhatsApp Part-Time "Task / Review Rating" Scam
TASK_SCAM_STRONG = [
    r"\bprepaid\s+task\b",
    r"\bmerchant\s+task\b",
    r"\b(?:unlock|complete)\s+(?:the\s+)?(?:vip|next)\s+task\b",
    r"\b(?:like|subscribe)\s+(?:to\s+)?(?:3|three|youtube)\s+videos?\b.{0,40}\b(?:earn|rs\.?|inr|₹|\d{3,4})\b",
    r"\brate\s+(?:google|hotels?|restaurants?|maps?)\b.{0,40}\b(?:earn|pay|paid|rs\.?|inr|₹|\d{3,4})\b",
    r"\bpart[- ]?time\s+(?:job|work)\b.{0,50}\b(?:telegram|like\s+videos?|google\s+review|daily\s+earn|₹|\brs\.?)\b",
]

TASK_SCAM_SUPPORTING = [
    r"\btelegram\b.{0,30}\b(?:manager|receptionist|teacher|mentor|@[a-z0-9_]+|group|channel)\b",
    r"\b(?:review|rating)\s+(?:task|job|commission)\b",
    r"\b(?:daily|weekly)\s+(?:salary|income|earning|payout)\s*(?:of\s*)?(?:rs\.?|inr|₹)?\s*\d{3,6}\b",
    r"\bwithdrawal\s+(?:frozen|locked|pending|tax|fee)\b",
]

# 5. Fake Loan App / Sextortion / Blackmail Threats
BLACKMAIL_LOAN_STRONG = [
    r"\b(?:send|share|leak|upload)\s+(?:your\s+)?(?:private|nude|intimate|edited|morphed|naked)\s+(?:photos?|pics?|videos?|images?)\b",
    r"\b(?:to\s+(?:all\s+)?(?:your\s+)?contacts?|contact\s+list|family\s+and\s+friends|relatives)\b.{0,40}\b(?:defame|expose|leak|shame|send\s+(?:your\s+)?(?:photo|video|pic|details))\b",
    r"\b(?:sextortion|blackmail)\b",
    r"\bpay\s+(?:now|immediately|within\s+\d+)\s+or\s+(?:i|we)\s+(?:will\s+)?(?:send|leak|post|share|expose)\b",
    r"\b(?:morphed|edited)\s+(?:photo|video|pic).{0,40}\b(?:pay|rs\.?|₹|send|money|contacts?)\b",
]

BLACKMAIL_LOAN_SUPPORTING = [
    r"\binstant\s+loan\s+app\b",
    r"\b(?:loan\s+recovery|defamation\s+notice|harassment|abusing\s+contacts)\b",
    r"\b(?:delete\s+(?:the\s+)?video|stop\s+upload)\b",
    r"\b(?:overdue\s+loan|late\s+penalty|auto[- ]?debit|gallery\s+access)\b",
]

# 6. USSD Call-Forwarding (*401*, *21*, *67*) & WhatsApp 6-Digit Code Hijack
USSD_FORWARD_RE = re.compile(r"(\*(?:401|402|21|61|62|67|004)\*[0-9+*#]{4,20}#?)")

WHATSAPP_HIJACK_RE = [
    r"\b(?:sent|send)\s+(?:you\s+)?(?:a\s+|the\s+)?6[- ]?digit\s+(?:code|otp|verification)\b.{0,50}\b(?:mistake|accidentally|forward|send\s+(?:it\s+)?back|share|tell\s+me)\b",
    r"\bwhatsapp\s+(?:verification|registration)\s+code\b.{0,50}\b(?:send|share|forward|mistake)\b",
    r"\bdial\s+\*(?:401|402|21|61|62|67)\*",
    r"\bcall\s+forwarding\b.{0,40}\b(?:dial|code|activate|delivery|courier|otp)\b",
]

# 7. Rental / PG / "Army Officer" Advance Deposit Scam
RENTAL_SCAM_STRONG = [
    r"\b(?:army|military|cis[fp])\s+officer\b.{0,60}\b(?:flat|pg|house|rent|olx|bike|car|token|gate\s*pass|transfer)\b",
    r"\b(?:gate\s*pass|visit\s+pass|visiting\s+charge)\b.{0,40}\b(?:refundable|pay|upi|rs\.?|₹|deposit|advance)\b",
    r"\brefundable\s+(?:booking|token|gate\s*pass|visit)\s+(?:amount|fee|deposit)\b",
    r"\bpay\s+(?:token|booking)\s+(?:amount|money)\s+before\s+(?:visit|viewing|inspection)\b",
]

# 8. "Hi Mom / New Number" Family Impersonation & eSIM Swap Scam
FAMILY_IMPERSONATION_STRONG = [
    r"\b(?:hi|hey|hello)\s+(?:mom|mum|dad|papa|mummy|amma|appa|bro|sis)\b.{0,60}\b(?:new\s+number|lost\s+(?:my\s+)?phone|dropped\s+(?:my\s+)?phone|broken\s+phone)\b",
    r"\b(?:this\s+is\s+my\s+new\s+number|save\s+my\s+new\s+number)\b.{0,60}\b(?:send\s+(?:money|rs\.?|₹)|urgent|transfer|pay|upi)\b",
    r"\besim\s+(?:activation|upgrade|swap|request)\b.{0,50}\b(?:urgent|share|otp|sms|approve|suspend|block)\b",
]

# Phone extraction (Indian mobile numbers + international / toll-free)
PHONE_RE = re.compile(
    r"(?:(?:\+91[\s-]?)|(?:0091[\s-]?)|(?:\b91[\s-]))?([6-9]\d{4}[\s-]?\d{5})\b"
)

SUPPORT_CONTEXT_RE = re.compile(
    r"\b(?:call|contact|helpline|support|customer\s*care|toll\s*free|whatsapp|reach\s+us|"
    r"immediately|urgent|disconnect|suspend|block|kyc|refund|officer|verify|update)\b",
    re.IGNORECASE,
)

# Offline verified official helpline directory (India)
OFFICIAL_HELPLINES: List[Dict[str, Any]] = [
    {
        "keys": ["sbi", "state bank"],
        "org": "State Bank of India (SBI)",
        "phone": "1800 1234 / 1800 2100",
        "website": "https://onlinesbi.sbi",
        "note": "Official 24x7 toll-free helpline. SBI never asks for OTP/PIN or APK installs.",
    },
    {
        "keys": ["hdfc"],
        "org": "HDFC Bank",
        "phone": "1800 202 6161 / 1860 267 6161",
        "website": "https://www.hdfcbank.com",
        "note": "Use only the official HDFC app or toll-free helpline on your card.",
    },
    {
        "keys": ["icici"],
        "org": "ICICI Bank",
        "phone": "1800 1080",
        "website": "https://www.icicibank.com",
        "note": "ICICI does not send KYC links or personal mobile numbers for support.",
    },
    {
        "keys": ["axis bank", "axisbank"],
        "org": "Axis Bank",
        "phone": "1860 419 5555 / 1860 500 5555",
        "website": "https://www.axisbank.com",
        "note": "Always verify card/account alerts inside the Axis Mobile app.",
    },
    {
        "keys": ["kotak"],
        "org": "Kotak Mahindra Bank",
        "phone": "1860 266 2666",
        "website": "https://www.kotak.com",
        "note": "Report unauthorized transactions immediately via official channels.",
    },
    {
        "keys": ["india post", "indiapost", "speed post", "parcel"],
        "org": "India Post",
        "phone": "1800 266 6868",
        "website": "https://www.indiapost.gov.in",
        "note": "Track parcels only at indiapost.gov.in—never via shortened links.",
    },
    {
        "keys": ["bescom", "electricity", "power bill", "disconnected tonight"],
        "org": "Electricity Board Safety",
        "phone": "1912 (National Electricity Helpline)",
        "website": "https://cybercrime.gov.in",
        "note": "Electricity boards never threaten instant 9:30 PM disconnection via personal mobile numbers.",
    },
    {
        "keys": ["trai", "telecom", "sim block", "sim will be blocked"],
        "org": "TRAI / DoT (Sanchar Saathi)",
        "phone": "1930 (Fraud Helpline)",
        "website": "https://sancharsaathi.gov.in/sfc/",
        "note": "TRAI never calls citizens to block SIMs or threaten arrest over video calls.",
    },
    {
        "keys": ["cbi", "ncb", "ed ", "police", "digital arrest", "cyber cell", "customs", "fedex", "dhl", "rbi"],
        "org": "National Cyber Crime Helpline",
        "phone": "1930",
        "website": "https://cybercrime.gov.in",
        "note": "Indian police/CBI/ED/RBI never conduct 'digital arrests' or demand money for verification.",
    },
    {
        "keys": ["loan app", "loan recovery", "instant loan", "overdue loan", "sachet"],
        "org": "RBI Sachet Portal (Illegal Loan Apps)",
        "phone": "1930 (Extortion / Fraud)",
        "website": "https://sachet.rbi.org.in",
        "note": "Report unregistered/predatory loan apps directly on RBI's official Sachet portal.",
    },
]


def _count_matches(patterns: List[str], text: str) -> int:
    return sum(1 for pat in patterns if re.search(pat, text, re.IGNORECASE))


def _mask_phone(digits: str) -> str:
    if len(digits) == 10:
        return f"{digits[:2]}••••{digits[-4:]}"
    return digits


def analyze_real_world_threats(message: str) -> Dict[str, Any]:
    """Detect Digital Arrest, malicious APK/remote-access lures, and fake helpline numbers."""
    text = (message or "").strip()
    lower = text.lower()

    warning_indicators: List[Dict[str, Any]] = []
    reality_checks: List[Dict[str, Any]] = []
    extracted_phones: List[Dict[str, Any]] = []
    official_helplines: List[Dict[str, Any]] = []
    risk_boost = 0
    explanations: List[str] = []
    override_category: str | None = None

    # 1. Digital Arrest / Law-Enforcement Impersonation
    strong_da = _count_matches(DIGITAL_ARREST_STRONG, text)
    support_da = _count_matches(DIGITAL_ARREST_SUPPORTING, text)
    if strong_da >= 1 or support_da >= 2:
        pts = 45 if strong_da >= 1 else 32
        risk_boost += pts
        override_category = "Digital arrest scam"
        warning_indicators.append({
            "code": "digital_arrest_impersonation",
            "label": "Digital Arrest / Authority Impersonation",
            "severity": "high",
            "risk_points": pts,
            "detail": (
                "Matches real-world 'digital arrest' / fake CBI, police, customs, or TRAI "
                "scam scripts demanding video calls, secrecy, or verification transfers."
            ),
        })
        reality_checks.append({
            "code": "digital_arrest",
            "title": "Reality Check: 'Digital Arrest' Does NOT Exist",
            "severity": "critical",
            "message": (
                "Indian police, CBI, ED, NCB, customs, RBI, and TRAI NEVER arrest anyone over "
                "Skype/WhatsApp video calls or ask you to transfer money to a 'safe' or "
                "'verification' account."
            ),
            "recovery_steps": [
                "Hang up immediately and stop responding—scammers rely on keeping you panicked and isolated.",
                "Never transfer money or share Aadhaar/PAN/bank statements over a video call.",
                "Verify by visiting your nearest police station or calling 1930.",
            ],
        })
        explanations.append(
            "Real-world threat match: Detected 'digital arrest' / fake authority impersonation pattern."
        )

    # 2. Malicious APK / Remote-Access App Lure
    apk_files = list(dict.fromkeys(m.group(1) for m in APK_FILE_RE.finditer(text)))
    remote_apps = [app for app in REMOTE_ACCESS_APPS if app in lower]
    apk_lure_hits = _count_matches(APK_LURE_TERMS, text)

    if apk_files or remote_apps or apk_lure_hits >= 2:
        pts = 42 if (apk_files or remote_apps) else 25
        risk_boost += pts
        if apk_files:
            detail = (
                f"Suspicious Android installer mentioned ({', '.join(apk_files[:3])}). "
                "Fake wedding-invite, e-challan, KYC, and electricity APKs steal SMS/OTPs."
            )
            title = f"Malicious APK Alert ({apk_files[0]})"
        elif remote_apps:
            detail = (
                f"Remote-access app mentioned ({', '.join(remote_apps[:2])}). "
                "Scammers use screen-sharing apps to steal OTPs and take over banking apps."
            )
            title = "Remote-Access App Scam Alert"
        else:
            detail = (
                "Matches common fake-app lure patterns (wedding invite, e-challan, electricity bill, "
                "or unknown-source install request)."
            )
            title = "Fake App / Install Lure Detected"

        if not override_category and (apk_files or remote_apps):
            override_category = "Malicious APK / App scam"

        warning_indicators.append({
            "code": "malicious_apk_or_remote_app",
            "label": title,
            "severity": "high" if (apk_files or remote_apps) else "medium",
            "risk_points": pts,
            "detail": detail,
        })
        reality_checks.append({
            "code": "malicious_apk",
            "title": title,
            "severity": "critical" if (apk_files or remote_apps) else "high",
            "message": detail,
            "recovery_steps": [
                "Do NOT open, download, or install any .apk file sent via WhatsApp or SMS.",
                "If already installed: turn ON Airplane Mode immediately to cut off the attacker.",
                "Uninstall the app (Settings → Apps), remove Accessibility permissions, and call 1930 if money was debited.",
            ],
        })
        explanations.append(f"Real-world threat match: {detail}")

    # 3. Task / Review-Rating Scam (Telegram & WhatsApp)
    strong_task = _count_matches(TASK_SCAM_STRONG, text)
    support_task = _count_matches(TASK_SCAM_SUPPORTING, text)
    if strong_task >= 1 or support_task >= 2:
        pts = 38 if strong_task >= 1 else 26
        risk_boost += pts
        if not override_category:
            override_category = "Job scams"
        warning_indicators.append({
            "code": "task_review_scam",
            "label": "Part-Time Task / Review Scam Pattern",
            "severity": "high" if strong_task >= 1 else "medium",
            "risk_points": pts,
            "detail": (
                "Matches Telegram/WhatsApp 'like videos / rate hotels' scams that pay ₹150–₹300 "
                "first to build trust, then trap victims in escalating 'prepaid tasks'."
            ),
        })
        reality_checks.append({
            "code": "task_scam",
            "title": "Trap Pattern: Why Task Scammers Pay You ₹150 First",
            "severity": "high",
            "message": (
                "Scammers intentionally send a small reward for liking videos or rating hotels "
                "to gain your trust. Soon after, they move you to a 'prepaid task' and freeze "
                "withdrawals until you deposit ₹10,000–₹2,00,000+."
            ),
            "recovery_steps": [
                "Never deposit money to 'unlock' a job task, VIP level, or frozen commission.",
                "Leave the Telegram/WhatsApp group immediately and block the recruiter.",
                "If you already transferred funds, call 1930 and file on cybercrime.gov.in with UTR numbers.",
            ],
        })
        explanations.append(
            "Real-world threat match: Detected Telegram/WhatsApp 'prepaid task / review & earn' scam script."
        )

    # 4. Fake Loan App / Sextortion / Blackmail Threats
    strong_bm = _count_matches(BLACKMAIL_LOAN_STRONG, text)
    support_bm = _count_matches(BLACKMAIL_LOAN_SUPPORTING, text)
    if strong_bm >= 1 or (support_bm >= 2 and re.search(r"\b(?:pay|rs\.?|₹|send|money|contacts?)\b", text, re.IGNORECASE)):
        pts = 45 if strong_bm >= 1 else 30
        risk_boost += pts
        if not override_category:
            override_category = "Blackmail / Loan app scam"
        warning_indicators.append({
            "code": "blackmail_loan_extortion",
            "label": "Blackmail / Predatory Loan App Threat",
            "severity": "high",
            "risk_points": pts,
            "detail": (
                "Contains extortion, morphed-photo/contact-list threats, or illegal loan-app "
                "harassment tactics designed to panic you into paying."
            ),
        })
        reality_checks.append({
            "code": "blackmail_loan",
            "title": "Do NOT Pay Blackmailers or Illegal Loan Apps",
            "severity": "critical",
            "message": (
                "Paying an extortionist or predatory loan agent almost never stops the threats—"
                "they immediately demand more money. Preserve evidence and report confidentially."
            ),
            "recovery_steps": [
                "Do NOT pay or respond to threats. Take screenshots of numbers, UPI IDs, and messages.",
                "Lock down privacy settings on WhatsApp, Instagram, and Facebook immediately.",
                "Report extortion at cybercrime.gov.in (or call 1930) and report illegal loan apps on sachet.rbi.org.in.",
            ],
        })
        explanations.append(
            "Real-world threat match: Detected extortion / blackmail or illegal loan-app harassment pattern."
        )

    # 5. USSD Call-Forwarding (*401* / *21*) & WhatsApp 6-Digit Account Hijack
    ussd_codes = list(dict.fromkeys(m.group(1) for m in USSD_FORWARD_RE.finditer(text)))
    hijack_hits = _count_matches(WHATSAPP_HIJACK_RE, text)
    if ussd_codes or hijack_hits >= 1:
        pts = 44 if ussd_codes else 36
        risk_boost += pts
        if not override_category:
            override_category = "Account hijack / Call-forwarding scam"
        detail = (
            f"Contains call-forwarding USSD code ({', '.join(ussd_codes[:2])}). "
            "Dialing it silently diverts your incoming calls and OTPs to the scammer's phone."
            if ussd_codes
            else "Asks you to forward a 6-digit verification/WhatsApp code—this lets scammers hijack your account."
        )
        warning_indicators.append({
            "code": "ussd_or_whatsapp_hijack",
            "label": "Call-Forwarding / Account Hijack Trap",
            "severity": "high",
            "risk_points": pts,
            "detail": detail,
        })
        reality_checks.append({
            "code": "account_hijack",
            "title": "Account Hijack / Call-Forwarding Alert",
            "severity": "critical",
            "message": detail,
            "recovery_steps": [
                "Do NOT dial *401*, *21*, *67*, or any code sent by a caller, delivery agent, or buyer.",
                "If you already dialed it, dial ##002# right now to cancel all call forwarding.",
                "Never share a 6-digit WhatsApp/SMS code—turn ON Two-Step Verification in WhatsApp Settings → Account.",
            ],
        })
        explanations.append(f"Real-world threat match: {detail}")

    # 6. Rental / PG / Advance Token Scam
    if _count_matches(RENTAL_SCAM_STRONG, text) >= 1:
        pts = 34
        risk_boost += pts
        if not override_category:
            override_category = "Rental / Advance-fee scam"
        warning_indicators.append({
            "code": "rental_advance_fee",
            "label": "Advance Deposit / Gate-Pass Scam",
            "severity": "high",
            "risk_points": pts,
            "detail": (
                "Matches common OLX / rental / PG scams demanding a 'refundable token' or "
                "'gate pass' before you visit the property or inspect the item."
            ),
        })
        reality_checks.append({
            "code": "rental_advance",
            "title": "Never Pay a 'Gate Pass' or Token Before Visiting",
            "severity": "high",
            "message": (
                "Scammers often pose as 'army officers' or transferred owners with below-market "
                "rent/prices and ask for a refundable deposit or gate pass via UPI before viewing."
            ),
            "recovery_steps": [
                "Never transfer money before physically visiting the property or verifying the seller.",
                "Reverse-search listing photos—scammers copy them from real listings.",
                "Report fraudulent listings on the platform and cybercrime.gov.in if you paid.",
            ],
        })
        explanations.append(
            "Real-world threat match: Detected advance-deposit / 'gate pass' / impersonated owner scam pattern."
        )

    # 7. Family Impersonation ("Hi Mom, New Number") & eSIM Swap Alert
    if _count_matches(FAMILY_IMPERSONATION_STRONG, text) >= 1:
        pts = 38
        risk_boost += pts
        if not override_category:
            override_category = "Impersonation / Account scam"
        warning_indicators.append({
            "code": "family_impersonation_or_esim",
            "label": "Family Impersonation / eSIM Swap Trap",
            "severity": "high",
            "risk_points": pts,
            "detail": (
                "Matches the 'new number + urgent money' impersonation scam or an unsolicited "
                "eSIM swap/activation alert."
            ),
        })
        reality_checks.append({
            "code": "family_impersonation",
            "title": "Stop & Call Their OLD Saved Number First",
            "severity": "critical",
            "message": (
                "Scammers message parents and friends pretending to have a lost/broken phone "
                "and urgently asking for money to a new number or UPI ID. For eSIM alerts, "
                "approving an unsolicited request cuts off your SIM and hands over your OTPs."
            ),
            "recovery_steps": [
                "Call the family member on their OLD saved number (or video-call them) before sending money.",
                "Do NOT forward or approve any unexpected eSIM activation SMS.",
                "If your SIM suddenly loses signal, contact your telecom provider immediately.",
            ],
        })
        explanations.append(
            "Real-world threat match: Detected family-impersonation ('new number') or eSIM swap alert."
        )

    # 8. Extract Indian mobile numbers & flag fake customer-care helplines
    seen_digits = set()
    has_support_context = bool(SUPPORT_CONTEXT_RE.search(text))
    matched_orgs = []
    for entry in OFFICIAL_HELPLINES:
        if any(k in lower for k in entry["keys"]):
            matched_orgs.append(entry)

    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if len(digits) != 10 or digits in seen_digits:
            continue
        seen_digits.add(digits)

        is_suspicious_helpline = has_support_context and bool(matched_orgs)
        reason = None
        if is_suspicious_helpline:
            reason = (
                "Personal 10-digit mobile number used alongside a bank/utility/government alert. "
                "Official organizations use toll-free/verified numbers, not personal mobile lines."
            )
        elif has_support_context:
            reason = "Verify this number independently—scammers frequently embed fake helpline numbers in SMS/WhatsApp alerts."

        extracted_phones.append({
            "number": digits,
            "masked": _mask_phone(digits),
            "is_personal_mobile": True,
            "suspicious": is_suspicious_helpline,
            "reason": reason,
        })

    if any(p["suspicious"] for p in extracted_phones):
        risk_boost += 24
        warning_indicators.append({
            "code": "fake_helpline_mobile",
            "label": "Suspicious Personal Helpline Number",
            "severity": "high",
            "risk_points": 24,
            "detail": (
                "This message lists a personal 10-digit mobile number as a bank, courier, "
                "utility, or government contact. Do NOT call it back."
            ),
        })
        explanations.append(
            "Fake helpline alert: Official banks, electricity boards, and government agencies do not "
            "ask you to call personal 10-digit mobile numbers for urgent alerts."
        )

    # Deduplicate matched official helplines (cap at 3)
    seen_orgs = set()
    for entry in matched_orgs:
        if entry["org"] in seen_orgs:
            continue
        seen_orgs.add(entry["org"])
        official_helplines.append({
            "org": entry["org"],
            "phone": entry["phone"],
            "website": entry["website"],
            "note": entry["note"],
        })
        if len(official_helplines) >= 3:
            break

    return {
        "risk_boost": min(55, risk_boost),
        "override_category": override_category,
        "warning_indicators": warning_indicators,
        "reality_checks": reality_checks,
        "extracted_phones": extracted_phones,
        "official_helplines": official_helplines,
        "explanations": explanations,
    }
