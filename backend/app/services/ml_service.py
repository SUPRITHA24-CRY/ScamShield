"""ML + Multilingual + Explainable AI inference service for ScamShield AI."""

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import MODEL_PATH, PROJECT_ROOT
from app.services.multilingual import analyze_categories_and_indicators, detect_language
from app.services.real_world_threats import analyze_real_world_threats
from app.services.url_analyzer import analyze_url, extract_urls, summarize_url_boost

# Reuse exact preprocessing and explainability helpers from ml/src/
ML_SRC_DIR = PROJECT_ROOT / "ml" / "src"
if str(ML_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(ML_SRC_DIR))

from predict import load_model_bundle, predict_message  # noqa: E402

SAFE_DISCLAIMER = (
    "Automated classification is probabilistic—a 'Safe' prediction does NOT guarantee "
    "that a message is legitimate. Never share OTPs, passwords, or banking details, "
    "and independently verify unexpected links or requests."
)
SCAM_DISCLAIMER = (
    "Do not click links, reply, or share OTPs/financial details. Verify directly "
    "with the official organization using a trusted phone number or website."
)
UNSUPPORTED_DISCLAIMER = (
    "This language/script is not currently supported by ScamShield AI (supported: English, "
    "Hindi, Kannada). Do not rely on this result to assume the message is safe—only "
    "embedded URLs (if any) were inspected offline."
)


class MLService:
    def __init__(self, model_path: Path = MODEL_PATH) -> None:
        self.model_path = model_path
        self.bundle: Optional[Dict[str, Any]] = None
        self.model_name: Optional[str] = None

    def load(self) -> None:
        self.bundle = load_model_bundle(self.model_path)
        self.model_name = self.bundle.get("model_name")

    @property
    def is_loaded(self) -> bool:
        return self.bundle is not None

    def analyze(self, message: str) -> Dict[str, Any]:
        if not self.is_loaded:
            raise RuntimeError("ML model is not loaded.")

        lang = detect_language(message)
        raw_urls = extract_urls(message)
        url_results = [analyze_url(u) for u in raw_urls]
        url_boost, url_notes, url_warnings = summarize_url_boost(url_results)
        cat_info = analyze_categories_and_indicators(message)
        rw_info = analyze_real_world_threats(message)

        warning_indicators: List[Dict[str, str]] = list(cat_info["warning_indicators"])
        warning_indicators.extend(rw_info["warning_indicators"])
        warning_indicators.extend(url_warnings)

        # Case 1: Unsupported script/language — be completely honest!
        if not lang["supported"]:
            url_risk = max((u["risk_score"] for u in url_results), default=0)
            risk_score = min(100, url_risk)
            classification = "Suspicious" if risk_score >= 25 else "Unsupported"
            risk_level = "High" if risk_score >= 65 else "Medium" if risk_score >= 25 else "Unknown"
            explanations = [
                f"Detected script/language is not supported (ScamShield AI supports English, Hindi, and Kannada).",
            ]
            if url_results:
                explanations.extend(url_notes)
                explanations.append("Embedded URL(s) were still inspected offline using lexical heuristics.")
            else:
                explanations.append("No embedded URLs were found to analyze offline.")

            return {
                "classification": classification,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "confidence_score": None,
                "scam_probability": None,
                "model_confidence": None,
                "primary_category": "None detected",
                "secondary_categories": [],
                "detected_language": lang,
                "analysis_method": "unsupported_language_url_only",
                "language_support_note": (
                    "Only English (ML + rules), Hindi (lexicon + rules), and Kannada (lexicon + rules) "
                    "are supported. No text scam probability is generated for unsupported languages."
                ),
                "suspicious_keywords": [],
                "warning_indicators": warning_indicators,
                "explanations": explanations,
                "urls_detected": url_results,
                "model_name": "Offline URL Analyzer only",
                "safety_disclaimer": UNSUPPORTED_DISCLAIMER,
            }

        # Case 2: Hindi / Kannada (or mixed) — honest lexicon & heuristic scoring
        if lang["code"] in {"hi", "kn", "hi-en", "kn-en", "hi-latn", "kn-latn"}:
            risk_score = min(100, cat_info["heuristic_risk_score"] + url_boost)
            is_scam = risk_score >= 35 or len(cat_info["all_detected_categories"]) >= 1 and risk_score >= 28
            classification = "Scam" if is_scam else "Safe"
            risk_level = "High" if risk_score >= 65 else "Medium" if risk_score >= 35 else "Low"

            # Rule-based confidence reflects strength of matched multilingual evidence (separate from risk_score)
            hit_count = len(cat_info["suspicious_phrases"])
            if is_scam:
                confidence_score = min(90.0, 55.0 + hit_count * 7.0 + (10.0 if url_boost > 0 else 0.0))
            else:
                confidence_score = 45.0  # Honestly low confidence when no lexicon rules match in non-English

            explanations: List[str] = []
            if is_scam:
                cats_str = ", ".join(cat_info["all_detected_categories"]) or "Suspicious patterns"
                explanations.append(
                    f"Flagged as Scam using {lang['label']} lexicon and heuristic rules. "
                    f"Matched category signal(s): {cats_str}."
                )
            else:
                explanations.append(
                    f"No strong {lang['label']} scam phrases were matched by the multilingual lexicon rules."
                )
            explanations.extend(url_notes)
            explanations.append(
                f"Note: Our Scikit-learn ML model was trained on English SMS only, so {lang['label']} "
                "messages are evaluated using transparent keyword/phrase and URL heuristics."
            )

            return {
                "classification": classification,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "confidence_score": round(confidence_score, 1),
                "scam_probability": None,
                "model_confidence": round(confidence_score / 100.0, 4),
                "primary_category": cat_info["primary_category"],
                "secondary_categories": cat_info["secondary_categories"],
                "detected_language": lang,
                "analysis_method": "multilingual_lexicon_and_heuristics",
                "language_support_note": (
                    f"Analyzed with {lang['label']} scam lexicon & URL heuristics. "
                    "The trained TF-IDF ML model is English-only and is not applied to non-English text."
                ),
                "suspicious_keywords": cat_info["suspicious_phrases"],
                "warning_indicators": warning_indicators,
                "explanations": explanations,
                "urls_detected": url_results,
                "reality_checks": rw_info["reality_checks"],
                "extracted_phones": rw_info["extracted_phones"],
                "official_helplines": rw_info["official_helplines"],
                "model_name": f"Multilingual Lexicon ({lang['label']}) + Offline URL Analyzer",
                "safety_disclaimer": SCAM_DISCLAIMER if is_scam else SAFE_DISCLAIMER,
            }

        # Case 3: English — ML Brain (Model 1: Binary Scam Detector + Model 2: 8-Category Classifier)
        ml_result = predict_message(message, model_path=self.model_path)
        scam_probability = float(ml_result["scam_probability"])
        model_confidence = float(ml_result["confidence"])
        classification = ml_result["prediction"]

        # Risk score comes directly from the trained ML scam probability (+ bounded offline URL & real-world threat checks)
        ml_risk = int(round(scam_probability * 100))
        risk_score = int(min(100, ml_risk + url_boost + rw_info["risk_boost"]))

        # Elevate when embedded high-risk URL or strong real-world threat pattern (digital arrest / APK / fake helpline) fires
        if classification == "Safe" and rw_info["risk_boost"] >= 32:
            classification = "Scam"
        elif classification == "Safe" and (url_boost >= 25 or rw_info["risk_boost"] >= 20) and risk_score >= 35:
            classification = "Suspicious"

        if risk_score >= 65:
            risk_level = "High"
        elif risk_score >= 35:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        # Category comes from the trained 8-category ML model when flagged as Scam (or specific real-world threat override)
        primary_category = rw_info["override_category"] or ml_result.get("primary_category", "None detected")
        if classification != "Safe" and primary_category == "None detected" and rw_info["override_category"]:
            primary_category = rw_info["override_category"]
        secondary_categories = ml_result.get("secondary_categories", [])
        category_probabilities = ml_result.get("category_probabilities", {})

        # Merge explainability keywords (top ML word n-grams + supporting rule phrases)
        merged_keywords: List[str] = []
        seen_kw = set()
        for kw in list(ml_result.get("top_model_terms", [])) + list(cat_info["suspicious_phrases"]):
            low = kw.lower()
            if low not in seen_kw:
                seen_kw.add(low)
                merged_keywords.append(kw)

        explanations: List[str] = [ml_result["explanation"]]
        explanations.extend(rw_info["explanations"])
        explanations.extend(url_notes)

        if classification == "Safe" and url_results:
            explanations.append(
                "Note: The text ML model predicted Safe, but this message contains URL(s). "
                "Inspect the offline URL report before clicking."
            )

        if classification == "Safe":
            explanations.append(
                "Important: A 'Safe' prediction means the ML model found low similarity to known scams "
                "in its training data—it is not a guarantee of safety."
            )

        return {
            "classification": classification,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "confidence_score": round(model_confidence * 100.0, 1),
            "scam_probability": round(scam_probability, 4),
            "model_confidence": round(model_confidence, 4),
            "primary_category": primary_category,
            "secondary_categories": secondary_categories,
            "category_probabilities": category_probabilities,
            "detected_language": lang,
            "analysis_method": "ml_binary_plus_ml_category_models",
            "language_support_note": (
                "Scored directly by two trained Scikit-learn models: Binary Scam Detector "
                "(Word+Char TF-IDF + Calibrated Linear SVM) and 8-Category Scam Classifier."
            ),
            "suspicious_keywords": merged_keywords,
            "warning_indicators": warning_indicators if classification != "Safe" else (rw_info["warning_indicators"] + url_warnings),
            "explanations": explanations,
            "urls_detected": url_results,
            "reality_checks": rw_info["reality_checks"],
            "extracted_phones": rw_info["extracted_phones"],
            "official_helplines": rw_info["official_helplines"],
            "model_name": ml_result["model_name"] or self.model_name or "unknown",
            "safety_disclaimer": SCAM_DISCLAIMER if classification != "Safe" else SAFE_DISCLAIMER,
        }


ml_service = MLService()
