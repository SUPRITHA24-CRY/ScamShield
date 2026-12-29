"""Offline, purely lexical URL risk analyzer with lookalike/typosquatting detection.

Security guarantee: This module NEVER opens, fetches, resolves DNS for,
executes, or connects to any URL. All checks operate strictly on the URL string.
"""

import ipaddress
import re
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit

import tldextract

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "rb.gy",
    "cutt.ly", "ow.ly", "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly",
}

PUBLIC_SUFFIX_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip",
    "mov", "info", "online", "site", "website", "buzz", "work", "support", "rest",
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "account", "bank", "otp", "kyc", "password", "pin", "cvv", "suspended",
    "blocked", "urgent", "refund", "claim", "prize", "lottery", "winner",
    "bonus", "reward", "wallet", "confirm", "unlock", "pay", "invoice", "parcel", "delivery",
}

# Protected brands with their legitimate primary domain labels for lookalike detection
PROTECTED_BRANDS: Dict[str, List[str]] = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk"],
    "google": ["google.com", "google.co.in"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com"],
    "netflix": ["netflix.com"],
    "whatsapp": ["whatsapp.com"],
    "instagram": ["instagram.com"],
    "facebook": ["facebook.com"],
    "github": ["github.com"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
    "onlinesbi": ["onlinesbi.sbi", "sbi.co.in"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "flipkart": ["flipkart.com"],
    "dhl": ["dhl.com", "dhl.co.in"],
    "fedex": ["fedex.com"],
    "indiapost": ["indiapost.gov.in"],
    "bluedart": ["bluedart.com"],
}

COMMON_BRAND_KEYWORDS = set(PROTECTED_BRANDS.keys()) | {"sbi", "hdfc", "icici", "axis", "gpay", "chase"}
TRUSTED_HOSTNAMES = {
    hostname
    for domains in PROTECTED_BRANDS.values()
    for domain in domains
    for hostname in (domain, f"www.{domain}")
} | {"github.com", "www.github.com"}

SUSPICIOUS_PATH_KEYWORDS = {
    "account", "auth", "bank", "claim", "kyc", "login", "password", "pay",
    "signin", "suspended", "update", "verify",
}

BRAND_IMPERSONATION_RISK_POINTS = 75

URL_EXTRACT_PATTERN = re.compile(
    r"(https?://\S+|www\.\S+|\b[a-zA-Z0-9-]+\.(?:com|net|org|in|co|info|xyz|top|tk|ml|ga|cf|ly|cc|link|click|site|online)\b(?:/\S*)?)",
    re.IGNORECASE,
)

SAFETY_DISCLAIMER = (
    "This URL was analyzed strictly offline using lexical heuristics (it was never visited, "
    "executed, or DNS-resolved). A low risk score does not guarantee a link is safe—always "
    "verify the sender and domain independently."
)


def extract_urls(text: str) -> List[str]:
    """Extract unique candidate URLs from a message without visiting them."""
    if not text:
        return []
    matches = [m.group(0).rstrip(".,);!?'\"") for m in URL_EXTRACT_PATTERN.finditer(text)]
    return list(dict.fromkeys(matches))


def _is_ip_host(hostname: str) -> bool:
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _normalize_homoglyphs(label: str) -> str:
    """Fold common lookalike character substitutions (e.g., paypa1 -> paypal, arnazon -> amazon)."""
    s = label.lower()
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    table = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    })
    return s.translate(table)


def _detect_lookalike_brand(registered_domain: str) -> Optional[Tuple[str, str]]:
    """Return a brand and reason when a registered domain resembles a protected brand."""
    if not registered_domain:
        return None

    domain_label = registered_domain.split(".", 1)[0]
    normalized_label = _normalize_homoglyphs(domain_label)
    for legit_domains in PROTECTED_BRANDS.values():
        if registered_domain in legit_domains:
            return None

    # Homoglyph exact match (e.g., paypa1.com and g00gle.com).
    for brand in PROTECTED_BRANDS:
        if domain_label != brand and normalized_label == brand:
            return brand, f"Registered domain '{registered_domain}' uses lookalike characters resembling '{brand}'."

    # High string similarity / typosquatting (e.g., paypall.com and amazn.com).
    for brand in PROTECTED_BRANDS:
        if len(brand) >= 5 and domain_label != brand:
            ratio = SequenceMatcher(None, normalized_label, brand).ratio()
            if 0.80 <= ratio < 1.0:
                return brand, f"Registered domain '{registered_domain}' is visually similar to '{brand}' (possible typosquatting)."

    # Hyphenated/combo brand inside the registered domain.
    if "-" in domain_label:
        domain_tokens = set(domain_label.split("-"))
        for brand in PROTECTED_BRANDS:
            if brand in domain_tokens and domain_label != brand:
                return brand, f"Registered domain '{registered_domain}' embeds brand '{brand}' with extra words or hyphens."

    return None


def _detect_brand_impersonation(registered_domain: str, subdomain: str) -> List[str]:
    """Find brand labels outside the registered domain they are meant to identify."""
    if not registered_domain:
        return []

    registered_label = registered_domain.split(".", 1)[0]
    registered_tokens = set(re.findall(r"[a-z0-9]+", registered_label))
    subdomain_tokens = {
        token
        for label in subdomain.split(".")
        for token in re.findall(r"[a-z0-9]+", label)
    }

    suspected_brands = []
    for brand in sorted(COMMON_BRAND_KEYWORDS):
        if registered_domain in PROTECTED_BRANDS.get(brand, []):
            continue
        if brand in registered_tokens or brand in subdomain_tokens:
            suspected_brands.append(brand)
    return suspected_brands


def _empty_result(
    classification: str,
    detail: str,
    *,
    indicator: str = "invalid_url",
    severity: str = "low",
    score: int = 0,
) -> Dict:
    warning = {
        "code": indicator,
        "label": "Invalid URL" if indicator == "invalid_url" else "Dangerous URL scheme",
        "severity": severity,
        "risk_points": score,
        "detail": detail,
    }
    return {
        "domain": "(unparsed)",
        "hostname": "",
        "subdomain": "",
        "registered_domain": "",
        "public_suffix": "",
        "scheme": "",
        "trusted_domain": False,
        "classification": classification,
        "risk_score": score,
        "risk_level": "High" if score >= 60 else "Unknown",
        "indicators": [indicator],
        "warning_indicators": [warning],
        "explanations": [detail],
        "analyzed_offline": True,
        "safety_disclaimer": SAFETY_DISCLAIMER,
    }


def analyze_url(raw_url: str) -> Dict:
    """Perform static lexical analysis on a URL string without ever visiting it."""
    url = raw_url.strip() if isinstance(raw_url, str) else ""
    if not url or any(character.isspace() for character in url):
        return _empty_result("Invalid", "The input is empty or contains whitespace and cannot be parsed as one URL.")

    indicators: List[str] = []
    warning_indicators: List[Dict[str, str]] = []
    explanations: List[str] = []
    score = 0

    def add_flag(code: str, label: str, severity: str, detail: str, points: int = 0) -> None:
        nonlocal score
        score += points
        indicators.append(code)
        explanations.append(detail)
        warning_indicators.append({
            "code": code,
            "label": label,
            "severity": severity,
            "risk_points": points,
            "detail": detail,
        })

    dangerous_scheme = re.match(r"^(javascript|data|vbscript|file):", url, re.IGNORECASE)
    if dangerous_scheme:
        return _empty_result(
            "High Risk",
            "Uses a potentially dangerous URL scheme instead of HTTP or HTTPS.",
            indicator="dangerous_scheme",
            severity="high",
            score=85,
        )
    scheme_match = re.match(r"^([a-z][a-z0-9+.-]*)://", url, re.IGNORECASE)
    if scheme_match and scheme_match.group(1).lower() not in {"http", "https"}:
        return _empty_result("Invalid", "Only HTTP and HTTPS URLs can be analyzed.")

    has_explicit_scheme = bool(re.match(r"^https?://", url, re.IGNORECASE))
    if not has_explicit_scheme and re.match(
        r"^[a-z][a-z0-9+.-]*:", url, re.IGNORECASE
    ) and not re.match(r"^[^/:]+:\d+(?:/|$)", url):
        return _empty_result("Invalid", "Only HTTP and HTTPS URLs can be analyzed.")

    try:
        parse_target = url if has_explicit_scheme or url.startswith("//") else f"//{url}"
        parsed = urlsplit(parse_target)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        parsed.port  # Accessing port validates malformed port values.
    except ValueError:
        return _empty_result("Invalid", "The URL authority or port is malformed.")

    if not hostname:
        return _empty_result("Invalid", "The URL does not contain a hostname.")
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return _empty_result("Invalid", "The hostname contains invalid internationalized domain characters.")
    if not _is_ip_host(hostname) and (
        len(hostname) > 253
        or any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in hostname.split(".")
        )
    ):
        return _empty_result("Invalid", "The hostname contains an invalid DNS label.")

    scheme = parsed.scheme.lower() if has_explicit_scheme else ""
    path_and_query = f"{parsed.path} {parsed.query}".lower()
    suffix_parts = PUBLIC_SUFFIX_EXTRACTOR(hostname) if not _is_ip_host(hostname) else None
    public_suffix = suffix_parts.suffix if suffix_parts else ""
    registered_domain = (
        ".".join(part for part in (suffix_parts.domain, public_suffix) if part)
        if suffix_parts and public_suffix
        else hostname if suffix_parts and not public_suffix
        else ""
    )
    subdomain = suffix_parts.subdomain if suffix_parts and public_suffix else ""
    trusted_domain = hostname in TRUSTED_HOSTNAMES

    if scheme == "http":
        add_flag(
            "unencrypted_http",
            "Unencrypted HTTP",
            "low",
            "Uses unencrypted HTTP instead of HTTPS.",
            15,
        )
    elif scheme == "https":
        add_flag(
            "https_scheme",
            "HTTPS transport",
            "low",
            "Uses HTTPS for transport encryption; this does not establish that the site itself is trustworthy.",
        )
    else:
        add_flag(
            "missing_scheme",
            "URL scheme not specified",
            "low",
            "No HTTP or HTTPS scheme was supplied, so the transport security cannot be determined.",
        )

    if trusted_domain:
        add_flag(
            "trusted_domain",
            "Configured trusted hostname",
            "low",
            "The hostname exactly matches a configured trusted hostname. This is one signal, not a guarantee that this URL or its content is safe.",
        )

    # 2. '@' credential/redirect obfuscation
    if "@" in parsed.netloc:
        add_flag(
            "at_symbol_obfuscation",
            "@-symbol URL obfuscation",
            "high",
            f"Contains user information before '@'; the actual hostname parsed by the browser is '{hostname}'.",
            40,
        )

    redirect_parameters = {
        "continue", "dest", "destination", "goto", "next", "redirect",
        "redirect_url", "return", "return_to", "target", "url",
    }
    external_redirect = None
    for key, value in parse_qsl(parsed.query, keep_blank_values=False):
        if key.lower() not in redirect_parameters:
            continue
        target = unquote(value).strip()
        if not target:
            continue
        target_scheme = re.match(r"^([a-z][a-z0-9+.-]*):", target, re.IGNORECASE)
        if target_scheme and target_scheme.group(1).lower() not in {"http", "https"}:
            continue
        if target.startswith("/") and not target.startswith("//"):
            continue
        try:
            target_url = urlsplit(
                target if re.match(r"^https?://", target, re.IGNORECASE)
                else f"//{target.lstrip('/')}"
            )
            target_hostname = (target_url.hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if (
            target_hostname
            and target_hostname != hostname
            and ("." in target_hostname or _is_ip_host(target_hostname))
        ):
            external_redirect = (key, target_hostname)
            break

    if external_redirect:
        parameter, target_hostname = external_redirect
        add_flag(
            "external_redirect_parameter",
            "External redirect parameter",
            "medium",
            f"The '{parameter}' parameter contains a different destination host ('{target_hostname}'). This may be an open redirect; the destination was not visited.",
            25,
        )

    # 3. IP address used as host
    if _is_ip_host(hostname):
        add_flag(
            "ip_address_host",
            "Raw IP address host",
            "high",
            "Uses a raw IP address instead of a registered domain name.",
            40,
        )

    # 4. URL shortener
    if registered_domain in SHORTENERS:
        add_flag(
            "url_shortener",
            "URL shortener",
            "medium",
            f"Uses a URL shortener ({hostname}) that hides the actual destination.",
            30,
        )

    # 5. Punycode / homograph attack indicator
    if "xn--" in hostname:
        add_flag(
            "punycode_homograph",
            "Punycode homograph domain",
            "high",
            "Contains punycode ('xn--'), which can spoof internationalized lookalike domains.",
            35,
        )

    # 6. Lookalike / typosquatting detection
    lookalike = _detect_lookalike_brand(registered_domain)
    if lookalike:
        _brand, reason = lookalike
        add_flag("lookalike_domain", "Lookalike / typosquat domain", "high", reason, 40)

    # 7. Suspicious TLD check
    tld = public_suffix.rsplit(".", 1)[-1] if public_suffix else ""
    if tld in SUSPICIOUS_TLDS:
        add_flag(
            f"suspicious_tld:.{tld}",
            f"High-abuse TLD (.{tld})",
            "medium",
            f"Uses a high-abuse top-level domain (.{tld}).",
            20,
        )

    # Ignore the conventional www label when counting subdomains.
    subdomain_labels = [label for label in subdomain.split(".") if label and label != "www"]
    if len(subdomain_labels) >= 3 and not _is_ip_host(hostname):
        add_flag(
            "excessive_subdomains",
            "Excessive subdomains",
            "medium",
            "Contains three or more non-www subdomain labels, which can obscure the registered domain.",
            15,
        )

    # 9. Excessive hyphens in domain
    if hostname.count("-") >= 3:
        add_flag(
            "excessive_hyphens",
            "Excessive hyphens in domain",
            "medium",
            "Domain contains multiple hyphens, a common phishing pattern.",
            15,
        )

    # 10. Very long URL
    if len(url) > 100:
        add_flag(
            "long_url",
            "Unusually long URL",
            "low",
            "Unusually long URL length, which can obscure the true destination or parameters.",
            10,
        )

    path_tokens = set(re.findall(r"[a-z0-9]+", parsed.path.lower()))
    matched_path_keywords = sorted(path_tokens & SUSPICIOUS_PATH_KEYWORDS)
    if matched_path_keywords:
        add_flag(
            "suspicious_path",
            "Suspicious URL path",
            "medium",
            f"Path contains credential, account, or payment-related terms ({', '.join(matched_path_keywords[:5])}).",
            12,
        )

    # Phishing keywords in the hostname/path/query.
    keyword_tokens = set(re.findall(r"[a-z0-9]+", f"{hostname} {path_and_query}"))
    matched_kw = sorted(
        kw for kw in PHISHING_KEYWORDS
        if all(part in keyword_tokens for part in kw.split("-"))
    )
    if matched_kw:
        kw_score = min(25, 10 + (len(matched_kw) - 1) * 5)
        add_flag(
            "phishing_keywords",
            "Sensitive phishing keywords",
            "medium",
            f"Contains sensitive/urgency keywords ({', '.join(matched_kw[:5])}).",
            kw_score,
        )

    # Check hostname labels against the parsed registered domain; ignore URL paths and substrings.
    suspected_brands = _detect_brand_impersonation(registered_domain, subdomain)
    if suspected_brands and not lookalike:
        add_flag(
            "possible_brand_impersonation",
            "Possible brand impersonation",
            "high",
            f"Mentions well-known brand(s) ({', '.join(suspected_brands[:3])}) outside the primary domain.",
            BRAND_IMPERSONATION_RISK_POINTS,
        )

    risk_score = min(100, score)
    if risk_score >= 60:
        classification = "High Risk"
        risk_level = "High"
    elif risk_score >= 25:
        classification = "Suspicious"
        risk_level = "Medium"
    else:
        classification = "Likely Legitimate"
        risk_level = "Low"
        if not explanations:
            explanations.append(
                "No obvious lexical red flags detected in the URL string. Still verify before opening."
            )

    return {
        "domain": hostname or "(unparsed)",
        "hostname": hostname,
        "subdomain": subdomain,
        "registered_domain": registered_domain,
        "public_suffix": public_suffix,
        "scheme": scheme,
        "trusted_domain": trusted_domain,
        "classification": classification,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "warning_indicators": warning_indicators,
        "explanations": explanations,
        "analyzed_offline": True,
        "safety_disclaimer": SAFETY_DISCLAIMER,
    }


def summarize_url_boost(url_results: List[Dict]) -> Tuple[int, List[str], List[Dict[str, str]]]:
    """Return a bounded risk score boost, explanation notes, and warning indicators from URLs."""
    if not url_results:
        return 0, [], []
    highest = max(r["risk_score"] for r in url_results)
    notes: List[str] = []
    warnings: List[Dict[str, str]] = []
    if highest >= 60:
        notes.append("Contains a high-risk URL with multiple lexical phishing/lookalike indicators.")
        warnings.append({
            "code": "embedded_high_risk_url",
            "label": "High-risk URL embedded",
            "severity": "high",
            "detail": "At least one embedded link scored 60+ on offline lexical risk checks.",
        })
        return 25, notes, warnings
    if highest >= 25:
        notes.append("Contains a suspicious or shortened URL that hides its destination.")
        warnings.append({
            "code": "embedded_suspicious_url",
            "label": "Suspicious or shortened URL embedded",
            "severity": "medium",
            "detail": "At least one embedded link uses a shortener or suspicious lexical pattern.",
        })
        return 12, notes, warnings
    return 0, notes, warnings
