"""Text cleaning, normalization, and suspicious signal extraction for ScamShield AI."""

import re
from typing import Dict, List

URL_PATTERN = re.compile(
    r"(https?://\S+|www\.\S+|\b[a-zA-Z0-9-]+\.(?:com|net|org|in|co|info|xyz|top|tk|ml|ga|cf|ly|cc|link|click|site|online)\b(?:/\S*)?)",
    re.IGNORECASE,
)
SHORTENER_PATTERN = re.compile(
    r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|rb\.gy|cutt\.ly|ow\.ly|shorturl\.at)\S*",
    re.IGNORECASE,
)
EMAIL_PATTERN = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"(?:\+?\d[\d\s\-().]{7,}\d)")
CURRENCY_PATTERN = re.compile(r"(?:£|\$|€|₹|\brs\.?|\binr\b|\busd\b|\bgbp\b)\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:rs\.?|inr|usd|gbp)\b", re.IGNORECASE)
LONG_NUMBER_PATTERN = re.compile(r"\b\d{4,}\b")
NON_ALPHANUM_PATTERN = re.compile(r"[^a-z0-9\s]")
WHITESPACE_PATTERN = re.compile(r"\s+")

# Curated heuristic keywords grouped by scam tactic (used for explainability, NOT as leakage into labels)
SCAM_KEYWORD_PATTERNS: Dict[str, List[str]] = {
    "Urgency / Threat": [
        r"\burgent\b", r"\bimmediately\b", r"\bact now\b", r"\blimited time\b",
        r"\bexpires?\b", r"\bexpiring\b", r"\bsuspended\b", r"\bblocked\b",
        r"\bdeactivated?\b", r"\bfinal warning\b", r"\b24 hours?\b", r"\btoday only\b",
    ],
    "Prize / Lottery / Free Offer": [
        r"\bwon\b", r"\bwinner\b", r"\bprize\b", r"\blottery\b", r"\bjackpot\b",
        r"\bfree\b", r"\bclaim\b", r"\bcongratulations?\b", r"\bcongrats\b",
        r"\baward(?:ed)?\b", r"\breward\b", r"\bcash\b", r"\bbonus\b", r"\bselected\b",
        r"\bguaranteed\b",
    ],
    "Banking / OTP / Credentials": [
        r"\botp\b", r"\bkyc\b", r"\bpin\b", r"\bcvv\b", r"\bpassword\b",
        r"\bbank\b", r"\baccount\b", r"\bverify\b", r"\bverification\b",
        r"\bcredit card\b", r"\bdebit card\b", r"\bupi\b", r"\brefund\b",
        r"\bupdate your\b", r"\blogin\b", r"\bsign in\b",
    ],
    "Job / Income Scam": [
        r"\bwork from home\b", r"\bpart[\s-]?time job\b", r"\bearn daily\b",
        r"\beasy money\b", r"\bno experience\b", r"\bquick cash\b", r"\binvestment\b",
        r"\bguaranteed returns?\b", r"\bcrypto\b",
    ],
    "Call-to-Action": [
        r"\bclick here\b", r"\bclick\b", r"\bcall now\b", r"\btext back\b",
        r"\breply\b", r"\btxt\b", r"\bvisit\b", r"\btap the link\b", r"\bhttp\b",
    ],
}

COMPILED_SCAM_PATTERNS: Dict[str, List[re.Pattern]] = {
    category: [re.compile(pat, re.IGNORECASE) for pat in patterns]
    for category, patterns in SCAM_KEYWORD_PATTERNS.items()
}


def clean_text(text: str) -> str:
    """Clean and normalize raw SMS text for TF-IDF vectorization.

    Replaces volatile entities (URLs, phone numbers, currency amounts, long codes)
    with consistent placeholder tokens so the model learns structural patterns
    rather than overfitting to specific numbers or domains.
    """
    if not isinstance(text, str):
        return ""

    text = text.strip().lower()
    text = URL_PATTERN.sub(" urltoken ", text)
    text = EMAIL_PATTERN.sub(" emailtoken ", text)
    text = CURRENCY_PATTERN.sub(" currencytoken ", text)
    text = PHONE_PATTERN.sub(" phonetoken ", text)
    text = LONG_NUMBER_PATTERN.sub(" numtoken ", text)
    text = NON_ALPHANUM_PATTERN.sub(" ", text)
    text = WHITESPACE_PATTERN.sub(" ", text).strip()
    return text


def extract_suspicious_signals(text: str) -> Dict[str, List[str]]:
    """Extract human-readable suspicious keywords, URLs, and risk categories."""
    if not isinstance(text, str) or not text.strip():
        return {"keywords": [], "categories": [], "urls": [], "shortened_urls": []}

    found_keywords: List[str] = []
    found_categories: List[str] = []

    for category, patterns in COMPILED_SCAM_PATTERNS.items():
        category_hit = False
        for pat in patterns:
            for match in pat.finditer(text):
                token = match.group(0).strip().lower()
                if token not in found_keywords:
                    found_keywords.append(token)
                category_hit = True
        if category_hit:
            found_categories.append(category)

    urls = list(dict.fromkeys(m.group(0) for m in URL_PATTERN.finditer(text)))
    shortened_urls = list(dict.fromkeys(m.group(0) for m in SHORTENER_PATTERN.finditer(text)))

    if urls and "Suspicious URL" not in found_categories:
        found_categories.append("Suspicious URL")

    return {
        "keywords": found_keywords,
        "categories": found_categories,
        "urls": urls,
        "shortened_urls": shortened_urls,
    }
