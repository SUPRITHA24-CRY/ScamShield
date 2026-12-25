"""Local prediction and explanation module for ScamShield AI (Binary + 8-Category ML)."""

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from preprocess import clean_text, extract_suspicious_signals  # noqa: E402

DEFAULT_MODEL_PATH = SRC_DIR.parent / "artifacts" / "scamshield_model.joblib"
DEFAULT_CATEGORY_MODEL_PATH = SRC_DIR.parent / "artifacts" / "scamshield_category_model.joblib"

_MODEL_BUNDLE_CACHE: Optional[Dict[str, Any]] = None
_CATEGORY_BUNDLE_CACHE: Optional[Dict[str, Any]] = None


def load_model_bundle(model_path: Path = DEFAULT_MODEL_PATH) -> Dict[str, Any]:
    global _MODEL_BUNDLE_CACHE
    if _MODEL_BUNDLE_CACHE is not None and model_path == DEFAULT_MODEL_PATH:
        return _MODEL_BUNDLE_CACHE

    if not model_path.exists():
        raise FileNotFoundError(
            f"Trained model not found at {model_path}. Run `python ml/src/train.py` first."
        )

    bundle = joblib.load(model_path)
    if model_path == DEFAULT_MODEL_PATH:
        _MODEL_BUNDLE_CACHE = bundle
    return bundle


def load_category_model_bundle(model_path: Path = DEFAULT_CATEGORY_MODEL_PATH) -> Optional[Dict[str, Any]]:
    global _CATEGORY_BUNDLE_CACHE
    if _CATEGORY_BUNDLE_CACHE is not None and model_path == DEFAULT_CATEGORY_MODEL_PATH:
        return _CATEGORY_BUNDLE_CACHE

    if not model_path.exists():
        return None

    bundle = joblib.load(model_path)
    if model_path == DEFAULT_CATEGORY_MODEL_PATH:
        _CATEGORY_BUNDLE_CACHE = bundle
    return bundle


def _get_top_model_terms(pipeline, cleaned_text: str, top_k: int = 6) -> List[str]:
    """Extract top positive TF-IDF word n-grams pushing the prediction toward Scam."""
    try:
        # Handle both legacy single-vectorizer Pipeline ("tfidf") and new FeatureUnion ("features")
        if "features" in pipeline.named_steps:
            union = pipeline.named_steps["features"]
            word_vec = dict(union.transformer_list).get("word")
            if word_vec is None:
                return []
            vec = word_vec.transform([cleaned_text])
            feature_names = word_vec.get_feature_names_out()
            n_word_features = len(feature_names)
        elif "tfidf" in pipeline.named_steps:
            word_vec = pipeline.named_steps["tfidf"]
            vec = word_vec.transform([cleaned_text])
            feature_names = word_vec.get_feature_names_out()
            n_word_features = len(feature_names)
        else:
            return []

        clf = pipeline.named_steps["clf"]
        nonzero = vec.nonzero()[1]
        if len(nonzero) == 0:
            return []

        weights = None
        if hasattr(clf, "coef_"):
            weights = clf.coef_[0]
        elif hasattr(clf, "calibrated_classifiers_"):
            coefs = []
            for cal_clf in clf.calibrated_classifiers_:
                est = getattr(cal_clf, "estimator", None)
                if est is not None and hasattr(est, "coef_"):
                    coefs.append(est.coef_[0])
            if coefs:
                weights = np.mean(coefs, axis=0)
        elif hasattr(clf, "feature_log_prob_") and clf.feature_log_prob_.shape[0] == 2:
            weights = clf.feature_log_prob_[1] - clf.feature_log_prob_[0]

        if weights is None:
            return []

        # Slice word-feature weights cleanly when using FeatureUnion
        word_weights = weights[:n_word_features]
        contributions = []
        for idx in nonzero:
            score = float(vec[0, idx] * word_weights[idx])
            if score > 0:
                contributions.append((feature_names[idx], score))

        contributions.sort(key=lambda x: x[1], reverse=True)
        stop_placeholders = {
            "urltoken", "phonetoken", "numtoken", "currencytoken", "emailtoken",
            "your", "to", "the", "a", "is", "in", "for", "and", "of", "on", "this",
        }
        readable = [term for term, _ in contributions if term not in stop_placeholders]
        return readable[:top_k]
    except Exception:
        return []


def predict_category(
    message: str,
    model_path: Path = DEFAULT_CATEGORY_MODEL_PATH,
) -> Dict[str, Any]:
    """Predict scam category probabilities using the trained 8-category ML model."""
    bundle = load_category_model_bundle(model_path)
    if bundle is None:
        return {"primary_category": "None detected", "secondary_categories": [], "category_probabilities": {}}

    cleaned = clean_text(message)
    pipe = bundle["pipeline"]
    classes = list(pipe.classes_)
    probs = pipe.predict_proba([cleaned])[0]

    ranked = sorted(
        [(cls, round(float(p), 4)) for cls, p in zip(classes, probs)],
        key=lambda x: x[1],
        reverse=True,
    )
    primary = ranked[0][0] if ranked else "None detected"
    secondary = [cls for cls, p in ranked[1:3] if p >= 0.12]
    return {
        "primary_category": primary,
        "secondary_categories": secondary,
        "category_probabilities": dict(ranked),
        "category_model_name": bundle.get("model_name", "8-Category ML Classifier"),
    }


def predict_message(
    message: str,
    model_path: Path = DEFAULT_MODEL_PATH,
    category_model_path: Path = DEFAULT_CATEGORY_MODEL_PATH,
) -> Dict[str, Any]:
    """Classify a single English message using the trained binary + 8-category ML models."""
    if not isinstance(message, str) or not message.strip():
        return {
            "prediction": "Safe",
            "confidence": 0.0,
            "scam_probability": 0.0,
            "suspicious_keywords": [],
            "explanation": "Empty message provided. Please enter a message to analyze.",
            "model_name": None,
            "primary_category": "None detected",
            "secondary_categories": [],
            "category_probabilities": {},
        }

    bundle = load_model_bundle(model_path)
    pipeline = bundle["pipeline"]
    model_name = bundle["model_name"]

    cleaned = clean_text(message)
    probs = pipeline.predict_proba([cleaned])[0]
    scam_prob = float(probs[1])
    pred_idx = int(scam_prob >= 0.5)
    prediction = "Scam" if pred_idx == 1 else "Safe"
    confidence = scam_prob if pred_idx == 1 else float(probs[0])

    signals = extract_suspicious_signals(message)
    model_terms = _get_top_model_terms(pipeline, cleaned, top_k=6)

    # Predict 8-category ML probabilities when message is flagged as Scam
    cat_result = (
        predict_category(message, model_path=category_model_path)
        if prediction == "Scam"
        else {"primary_category": "None detected", "secondary_categories": [], "category_probabilities": {}}
    )

    suspicious_keywords: List[str] = list(signals["keywords"])
    if prediction == "Scam":
        for term in model_terms:
            if term not in suspicious_keywords:
                suspicious_keywords.append(term)

    if prediction == "Scam":
        cat_label = cat_result["primary_category"]
        cat_prob = cat_result["category_probabilities"].get(cat_label, 0.0)
        reasons = [f"ML binary model predicts Scam ({scam_prob * 100:.1f}% scam probability)"]
        if cat_label != "None detected":
            reasons.append(f"ML category model identifies '{cat_label}' ({cat_prob * 100:.1f}%)")
        if model_terms:
            reasons.append(f"top model-weighted terms: {', '.join(model_terms[:5])}")
        if signals["shortened_urls"]:
            reasons.append("contains a shortened URL that hides the destination")
        explanation = f"Flagged by {model_name}: " + "; ".join(reasons) + "."
    else:
        explanation = (
            f"Predicted Safe by {model_name} ({confidence * 100:.1f}% confidence, "
            f"{scam_prob * 100:.1f}% scam probability). "
            "Remember: probabilistic predictions are not a guarantee of safety."
        )

    return {
        "prediction": prediction,
        "confidence": round(confidence, 4),
        "scam_probability": round(scam_prob, 4),
        "suspicious_keywords": suspicious_keywords,
        "top_model_terms": model_terms,
        "explanation": explanation,
        "model_name": model_name,
        "primary_category": cat_result["primary_category"],
        "secondary_categories": cat_result["secondary_categories"],
        "category_probabilities": cat_result["category_probabilities"],
    }


def _run_demo() -> None:
    samples = [
        "URGENT! Your HDFC bank account KYC is pending. Update your PAN card immediately.",
        "Scan this QR code and enter your UPI PIN to receive Rs 2000 cashback on PhonePe.",
        "Your OTP for login is 482910. Please do not share it with anyone.",
        "Congratulations! You have won a £1000 cash prize. Call 09061701461 now to claim your reward!",
        "Hey, are we still meeting for lunch at 1pm tomorrow near the library?",
    ]
    print("=== ScamShield AI ML Brain Demo ===\n")
    for i, msg in enumerate(samples, 1):
        res = predict_message(msg)
        print(f"[{i}] {msg}")
        print(f"    -> Prediction : {res['prediction']} | Scam Prob: {res['scam_probability']*100:.1f}% | Cat: {res['primary_category']}")
        if res["category_probabilities"]:
            top3 = list(res["category_probabilities"].items())[:3]
            print(f"    -> Top 3 Cats : {top3}")
        print(f"    -> Explanation: {res['explanation']}\n")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        query = " ".join(sys.argv[1:])
        print(json.dumps(predict_message(query), indent=2))
    else:
        _run_demo()
