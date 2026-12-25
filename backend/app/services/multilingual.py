"""Multilingual script detection, 8-category scam classification, and explainable warning indicators.

Honesty guarantee:
- The trained Scikit-learn ML model (`scamshield_model.joblib`) was trained strictly
  on English SMS data.
- For Hindi (Devanagari / Hinglish) and Kannada (Kannada script / Kanglish), we DO NOT
  pretend the English ML model understands them. Instead, we apply transparent,
  testable multilingual lexicon & heuristic rules across all 8 scam categories and
  explicitly report `analysis_method` and `language_support_note`.
- For scripts outside English, Hindi, and Kannada, we honestly report `unsupported`.
"""

import re
from typing import Dict, List, Tuple

DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
KANNADA_RE = re.compile(r"[\u0C80-\u0CFF]")
LATIN_RE = re.compile(r"[A-Za-z]")
# Detect other non-ASCII scripts (Arabic, Cyrillic, CJK, Tamil, Telugu, etc.)
OTHER_SCRIPT_RE = re.compile(
    r"[\u0600-\u06FF\u0400-\u04FF\u4E00-\u9FFF\u3040-\u30FF\uAC00-\uD7AF\u0B80-\u0BFF\u0C00-\u0C7F\u0D00-\u0D7F\u0A80-\u0AFF\u0980-\u09FF]"
)

# Distinctive Hinglish / Kanglish lexical markers (for Romanized detection)
HINGLISH_MARKERS = {
    "aapka", "aapke", "aapki", "khata", "band", "turant", "paise", "jeet", "jeeta",
    "bhejo", "bhejen", "batao", "batayen", "inaam", "naukri", "kamao", "karen",
    "karo", "abhi", "jaldi", "khaata", "khatam", "bhej", "dijiye", "naam", "nikla",
}
KANGLISH_MARKERS = {
    "nimma", "khate", "taksanave", "taksna", "hana", "geddiddira", "geddu", "kalisi",
    "kalisiri", "heliri", "kelsa", "udyoga", "bandagide", "nirbandhisa", "eega",
    "thumba", "bega", "maadi", "madi", "siguttade", "barutte", "illa", "bahumana",
}

# 8 scam categories with English + Hindi (Devanagari/Hinglish) + Kannada (Unicode/Kanglish) patterns
CATEGORY_PATTERNS: Dict[str, Dict[str, List[str]]] = {
    "Banking fraud": {
        "phrases": [
            # English
            r"\bbank account\b", r"\baccount (?:has been |is )?(?:suspended|blocked|frozen|deactivated|closed)\b",
            r"\bkyc (?:update|pending|expired|verification|blocked)\b", r"\bupdate (?:your )?kyc\b",
            r"\bpan card\b", r"\baadhaar\b", r"\bcredit card\b", r"\bdebit card\b",
            r"\bnet banking\b", r"\bnetbanking\b", r"\bcard blocked\b", r"\bsbi\b", r"\bhdfc\b", r"\bicici\b",
            # Hindi
            r"बैंक खाता", r"खाता बंद", r"खाता निलंबित", r"केवाईसी", r"पैन कार्ड", r"डेबिट कार्ड", r"क्रेडिट कार्ड",
            r"\bkhata band\b", r"\bkhaata band\b", r"\bbank khata\b", r"\bkyc update\b",
            # Kannada
            r"ಬ್ಯಾಂಕ್ ಖಾತೆ", r"ಖಾತೆ ಬ್ಲಾಕ್", r"ಖಾತೆ ಸ್ಥಗಿತ", r"ಕೆವೈಸಿ", r"ಪ್ಯಾನ್ ಕಾರ್ಡ್", r"ಕಾರ್ಡ್ ಬ್ಲಾಕ್",
            r"\bkhate band\b", r"\bkhate block\b", r"\bbank khate\b",
        ],
        "weight": 28,
        "severity": "high",
    },
    "UPI fraud": {
        "phrases": [
            # English
            r"\bupi\b", r"\bupi pin\b", r"\bcollect request\b", r"\bapprove (?:the )?request\b",
            r"\bpaytm\b", r"\bphonepe\b", r"\bgoogle pay\b", r"\bgpay\b", r"\bbhim\b",
            r"\bscan (?:this |the )?qr\b", r"\bqr code to receive\b", r"\benter (?:your )?pin to receive\b",
            r"\brefund (?:via |to )?upi\b", r"\bcashback (?:in |to )?upi\b",
            # Hindi
            r"यूपीआई", r"पिन दर्ज करें", r"क्यूआर कोड", r"पैसे प्राप्त करने", r"रिफंड", r"पेटीएम", r"फोनपे",
            r"\bupi pin\b", r"\bqr scan\b", r"\bpaise lene ke liye\b",
            # Kannada
            r"ಯುಪಿಐ", r"ಪಿನ್ ನಮೂದಿಸಿ", r"ಕ್ಯೂಆರ್ ಕೋಡ್", r"ಹಣ ಪಡೆಯಲು", r"ಪೇಟಿಎಂ", r"ಫೋನ್‌ಪೇ",
            r"\bhana padeyalu\b", r"\bqr scan maadi\b",
        ],
        "weight": 32,
        "severity": "high",
    },
    "OTP theft": {
        "phrases": [
            # English
            r"\bshare (?:your |the )?otp\b", r"\bsend (?:your |the )?otp\b", r"\bprovide (?:your )?otp\b",
            r"\btell (?:me |us )?(?:your )?otp\b", r"\bforward (?:the )?otp\b", r"\benter (?:the )?otp\b",
            r"\bone[- ]time password\b", r"\bverification code\b", r"\bsecurity code\b", r"\b6[- ]digit code\b",
            r"\botp\b", r"\bcvv\b",
            # Hindi
            r"ओटीपी", r"ओटीपी शेयर", r"ओटीपी भेजें", r"ओटीपी बताएं", r"सत्यापन कोड",
            r"\botp bhejo\b", r"\botp batao\b", r"\botp batayen\b", r"\botp share\b",
            # Kannada
            r"ಒಟಿಪಿ", r"ಒಟಿಪಿ ಕಳುಹಿಸಿ", r"ಒಟಿಪಿ ಹೇಳಿ", r"ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಿ", r"ದೃಢೀಕರಣ ಕೋಡ್",
            r"\botp kalisi\b", r"\botp heliri\b", r"\botp share maadi\b",
        ],
        "weight": 35,
        "severity": "high",
    },
    "Phishing": {
        "phrases": [
            # English
            r"\bverify (?:your )?(?:account|identity|email|login|details)\b",
            r"\bclick (?:here|the link|below)\b", r"\btap (?:the )?link\b",
            r"\blogin (?:now|immediately|here)\b", r"\bsign in (?:now|to verify)\b",
            r"\breset (?:your )?password\b", r"\bconfirm (?:your )?details\b",
            r"\bunusual (?:login|activity)\b", r"\bunauthorized (?:access|attempt)\b",
            # Hindi
            r"लिंक पर क्लिक", r"खाता सत्यापित", r"लॉगिन करें", r"पासवर्ड रीसेट", r"अपनी जानकारी अपडेट",
            r"\blink par click\b", r"\bclick karein\b", r"\bverify karein\b",
            # Kannada
            r"ಲಿಂಕ್ ಕ್ಲಿಕ್", r"ಲಿಂಕ್ ಮೇಲೆ ಕ್ಲಿಕ್", r"ಖಾತೆ ದೃಢೀಕರಿಸಿ", r"ಲಾಗಿನ್ ಮಾಡಿ", r"ಪಾಸ್‌ವರ್ಡ್ ಬದಲಾಯಿಸಿ",
            r"\blink click maadi\b", r"\bverify maadi\b",
        ],
        "weight": 26,
        "severity": "high",
    },
    "Job scams": {
        "phrases": [
            # English
            r"\bwork from home\b", r"\bpart[- ]time job\b", r"\bremote job\b",
            r"\bearn (?:daily|weekly|per day|\$\d+|rs\.?\s?\d+|₹\s?\d+)\b",
            r"\bno experience(?: needed| required)?\b", r"\beasy money\b",
            r"\bregistration fee\b", r"\blike and subscribe\b", r"\btask job\b",
            r"\bwhatsapp hr\b", r"\btelegram job\b", r"\bhiring immediately\b",
            # Hindi
            r"घर बैठे", r"पार्ट टाइम जॉब", r"नौकरी", r"रोज कमाएं", r"बिना अनुभव", r"रजिस्ट्रेशन फीस",
            r"\bghar baithe\b", r"\bpart time job\b", r"\broz kamao\b", r"\bnaukri\b",
            # Kannada
            r"ಮನೆಯಿಂದಲೇ ಕೆಲಸ", r"ಪಾರ್ಟ್ ಟೈಮ್ ಕೆಲಸ", r"ಉದ್ಯೋಗ", r"ಪ್ರತಿದಿನ ಸಂಪಾದಿಸಿ", r"ಅನುಭವ ಬೇಕಿಲ್ಲ",
            r"\bmaneyindale kelsa\b", r"\bpart time kelsa\b", r"\budyoga\b",
        ],
        "weight": 28,
        "severity": "medium",
    },
    "Lottery scams": {
        "phrases": [
            # English
            r"\blottery\b", r"\bjackpot\b", r"\blucky draw\b", r"\blucky winner\b",
            r"\byou (?:have )?won\b", r"\bwon (?:a )?(?:prize|cash|reward|car|iphone|\$|£|₹)\b",
            r"\bclaim (?:your )?(?:prize|reward|winnings|cash)\b", r"\bkbc\b",
            r"\bcongratulations?\b", r"\bcongrats\b", r"\bfree gift\b", r"\bprize money\b",
            # Hindi
            r"लॉटरी", r"इनाम", r"बधाई हो", r"जीत गए", r"जीता है", r"लकी ड्रॉ", r"केबीसी", r"नकद इनाम",
            r"\blottery jeet\b", r"\binaam\b", r"\bjeeta hai\b", r"\bbadhai ho\b",
            # Kannada
            r"ಲಾಟರಿ", r"ಬಹುಮಾನ", r"ಗೆದ್ದಿದ್ದೀರಾ", r"ಅಭಿನಂದನೆಗಳು", r"ಲಕ್ಕಿ ಡ್ರಾ", r"ನಗದು ಬಹುಮಾನ",
            r"\blottery geddiddira\b", r"\bbahumana\b", r"\bgeddiddira\b",
        ],
        "weight": 32,
        "severity": "high",
    },
    "Investment scams": {
        "phrases": [
            # English
            r"\bguaranteed returns?\b", r"\bdouble (?:your )?money\b", r"\bhigh returns?\b",
            r"\bcrypto(?:currency)?\b", r"\bbitcoin\b", r"\bforex\b", r"\btrading group\b",
            r"\bstock tips?\b", r"\bvip (?:group|signal|trading)\b", r"\bponzi\b",
            r"\binvest (?:now|today|rs\.?\s?\d+|\$\d+|₹\s?\d+)\b", r"\b100% profit\b", r"\brisk[- ]free\b",
            # Hindi
            r"गारंटीड रिटर्न", r"पैसा डबल", r"दोगुना पैसा", r"निवेश करें", r"क्रिप्टो", r"मुनाफा", r"ट्रेडिंग ग्रुप",
            r"\bpaisa double\b", r"\bguaranteed return\b", r"\bnivesh\b",
            # Kannada
            r"ಖಚಿತ ಲಾಭ", r"ಹಣ ದ್ವಿಗುಣ", r"ಹೂಡಿಕೆ", r"ಕ್ರಿಪ್ಟೋ", r"ಟ್ರೇಡಿಂಗ್ ಗ್ರೂಪ್",
            r"\bhana double\b", r"\bkhachita labha\b", r"\bhoodike\b",
        ],
        "weight": 30,
        "severity": "high",
    },
    "Delivery scams": {
        "phrases": [
            # English
            r"\bparcel\b", r"\bpackage\b", r"\bcourier\b", r"\bshipment\b", r"\bdelivery (?:failed|attempt|pending|hold|held)\b",
            r"\bcustoms (?:fee|clearance|duty|hold)\b", r"\baddress (?:incomplete|incorrect|update)\b",
            r"\breschedule (?:your )?delivery\b", r"\bdhl\b", r"\bfedex\b", r"\bindia post\b", r"\bbluedart\b",
            r"\btrack (?:your )?parcel\b",
            # Hindi
            r"पार्सल", r"डिलीवरी फेल", r"कूरियर", r"पता अधूरा", r"कस्टम शुल्क", r"इंडिया पोस्ट",
            r"\bparcel hold\b", r"\bdelivery fail\b", r"\baddress update\b",
            # Kannada
            r"ಪಾರ್ಸಲ್", r"ಡೆಲಿವರಿ ವಿಫಲ", r"ಕೊರಿಯರ್", r"ವಿಳಾಸ ಅಪೂರ್ಣ", r"ಕಸ್ಟಮ್ ಶುಲ್ಕ",
            r"\bparcel bandide\b", r"\bdelivery failed\b",
        ],
        "weight": 26,
        "severity": "medium",
    },
}

# General urgency / threat patterns across languages
URGENCY_PATTERNS: List[str] = [
    # English
    r"\burgent\b", r"\bimmediately\b", r"\bact now\b", r"\bfinal warning\b",
    r"\b24 hours?\b", r"\btoday only\b", r"\bexpir(?:e|es|ing|ed)\b", r"\bpermanent(?:ly)? block\b",
    r"\blegal action\b", r"\bpolice\b", r"\barrest\b", r"\bpenalty\b",
    # Hindi
    r"तुरंत", r"जल्दी", r"अंतिम चेतावनी", r"24 घंटे", r"आज ही", r"कानूनी कार्रवाई",
    r"\bturant\b", r"\bjaldi\b",
    # Kannada
    r"ತಕ್ಷಣವೇ", r"ತುರ್ತು", r"ಕೊನೆಯ ಎಚ್ಚರಿಕೆ", r"24 ಗಂಟೆ", r"ಕಾನೂನು ಕ್ರಮ",
    r"\btaksanave\b", r"\bturtu\b",
]

# Legitimate safety-reminder phrasing (reduces false positives on real bank OTP SMS)
SAFE_OTP_REMINDER_RE = re.compile(
    r"(?:do not|don't|never)\s+share\s+(?:it|this|your|the)(?:\s+(?:otp|code|pin))?|"
    r"किसी के साथ.*साझा न करें|share na karein|ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ",
    re.IGNORECASE,
)

COMPILED_CATEGORIES = {
    cat: {
        "patterns": [re.compile(p, re.IGNORECASE) for p in cfg["phrases"]],
        "weight": cfg["weight"],
        "severity": cfg["severity"],
    }
    for cat, cfg in CATEGORY_PATTERNS.items()
}
COMPILED_URGENCY = [re.compile(p, re.IGNORECASE) for p in URGENCY_PATTERNS]


def detect_language(text: str) -> Dict[str, str]:
    """Accurately detect English, Hindi, Kannada, Mixed, or Unsupported scripts.

    Never claims support for languages outside English, Hindi, and Kannada.
    """
    if not text or not text.strip():
        return {"code": "unknown", "label": "Unknown", "supported": False, "script": "none"}

    dev_count = len(DEVANAGARI_RE.findall(text))
    kan_count = len(KANNADA_RE.findall(text))
    lat_count = len(LATIN_RE.findall(text))
    other_count = len(OTHER_SCRIPT_RE.findall(text))

    total_alpha = dev_count + kan_count + lat_count + other_count
    if total_alpha == 0:
        return {"code": "unknown", "label": "Unknown", "supported": False, "script": "symbols"}

    # Unsupported non-Latin scripts dominate
    if other_count > 0 and other_count >= max(dev_count, kan_count, lat_count):
        return {
            "code": "unsupported",
            "label": "Unsupported Language",
            "supported": False,
            "script": "other",
        }

    if kan_count >= 2 and lat_count >= 4:
        return {"code": "kn-en", "label": "Kannada + English (Mixed)", "supported": True, "script": "mixed"}
    if dev_count >= 2 and lat_count >= 4:
        return {"code": "hi-en", "label": "Hindi + English (Mixed)", "supported": True, "script": "mixed"}
    if kan_count >= 2:
        return {"code": "kn", "label": "Kannada", "supported": True, "script": "kannada"}
    if dev_count >= 2:
        return {"code": "hi", "label": "Hindi", "supported": True, "script": "devanagari"}

    # Check for Romanized Hindi (Hinglish) or Romanized Kannada (Kanglish)
    words = set(re.findall(r"[a-z]+", text.lower()))
    hi_hits = len(words & HINGLISH_MARKERS)
    kn_hits = len(words & KANGLISH_MARKERS)
    if kn_hits >= 2 and kn_hits > hi_hits:
        return {"code": "kn-latn", "label": "Kannada (Romanized)", "supported": True, "script": "latin"}
    if hi_hits >= 2:
        return {"code": "hi-latn", "label": "Hindi (Romanized)", "supported": True, "script": "latin"}

    if lat_count > 0 and other_count == 0:
        return {"code": "en", "label": "English", "supported": True, "script": "latin"}

    return {
        "code": "unsupported",
        "label": "Unsupported Language",
        "supported": False,
        "script": "other",
    }


def analyze_categories_and_indicators(text: str) -> Dict:
    """Identify matching scam categories, phrases, urgency cues, and structured warning indicators."""
    category_scores: Dict[str, int] = {}
    matched_by_category: Dict[str, List[str]] = {}
    all_phrases: List[str] = []

    for cat, cfg in COMPILED_CATEGORIES.items():
        hits: List[str] = []
        for pat in cfg["patterns"]:
            for m in pat.finditer(text):
                phrase = m.group(0).strip()
                phrase_key = phrase.lower()
                if phrase_key not in [h.lower() for h in hits]:
                    hits.append(phrase)
                if phrase_key not in [a.lower() for a in all_phrases]:
                    all_phrases.append(phrase)
        if hits:
            category_scores[cat] = cfg["weight"] + min(20, (len(hits) - 1) * 10)
            matched_by_category[cat] = hits

    urgency_hits: List[str] = []
    for pat in COMPILED_URGENCY:
        for m in pat.finditer(text):
            phrase = m.group(0).strip()
            if phrase.lower() not in [u.lower() for u in urgency_hits]:
                urgency_hits.append(phrase)
            if phrase.lower() not in [a.lower() for a in all_phrases]:
                all_phrases.append(phrase)

    has_safe_otp_reminder = bool(SAFE_OTP_REMINDER_RE.search(text))

    # Avoid false positive OTP theft label on legitimate "do not share OTP" messages
    if has_safe_otp_reminder and "OTP theft" in matched_by_category:
        # Only down-weight if there are no active solicitation phrases ("send/share/tell/forward otp")
        active_theft = any(
            re.search(r"share\s+(?:your\s+)?otp|send\s+(?:your\s+)?otp|tell\s+(?:me\s+)?otp|forward\s+otp|भेजें|बताएं|ಕಳುಹಿಸಿ|ಹೇಳಿ", h, re.IGNORECASE)
            for h in matched_by_category["OTP theft"]
        )
        if not active_theft:
            del category_scores["OTP theft"]
            del matched_by_category["OTP theft"]

    ranked_categories: List[Tuple[str, int]] = sorted(
        category_scores.items(), key=lambda kv: kv[1], reverse=True
    )

    warning_indicators: List[Dict[str, str]] = []
    for cat, _score in ranked_categories:
        cfg = COMPILED_CATEGORIES[cat]
        phrases_preview = ", ".join(matched_by_category[cat][:4])
        warning_indicators.append({
            "code": f"category_{cat.lower().replace(' ', '_')}",
            "label": f"{cat} signal",
            "severity": cfg["severity"],
            "detail": f"Matched indicator(s): {phrases_preview}.",
        })

    if urgency_hits:
        warning_indicators.append({
            "code": "urgency_pressure",
            "label": "Urgency or threat pressure",
            "severity": "medium",
            "detail": f"Pressures immediate action using: {', '.join(urgency_hits[:4])}.",
        })

    # Compute heuristic risk score for multilingual (non-English) scoring
    raw_heuristic_score = sum(min(40, s) for _, s in ranked_categories[:2])
    if urgency_hits:
        raw_heuristic_score += 18
    if has_safe_otp_reminder and not ranked_categories:
        raw_heuristic_score = max(0, raw_heuristic_score - 20)
    heuristic_risk_score = min(100, raw_heuristic_score)

    primary_category = ranked_categories[0][0] if ranked_categories else "None detected"
    secondary_categories = [c for c, _ in ranked_categories[1:3]]

    return {
        "primary_category": primary_category,
        "secondary_categories": secondary_categories,
        "all_detected_categories": [c for c, _ in ranked_categories],
        "suspicious_phrases": all_phrases,
        "urgency_hits": urgency_hits,
        "warning_indicators": warning_indicators,
        "heuristic_risk_score": heuristic_risk_score,
        "has_safe_otp_reminder": has_safe_otp_reminder,
    }
