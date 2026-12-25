"""Train, compare, evaluate, and save ScamShield AI's TWO ML models.

Models trained & saved:
1. Binary Scam Detector (`ml/artifacts/scamshield_model.joblib`):
   - FeatureUnion(word n-grams 1-2, char_wb n-grams 3-5)
   - Compares Logistic Regression, Multinomial Naive Bayes, and Calibrated Linear SVM
   - Reports BOTH:
     (a) Combined Hold-Out Test Set metrics (UCI + modern curated)
     (b) Real UCI SMS Spam Collection Hold-Out Subset metrics (100% transparency)
   - Also reports ROC-AUC and Confusion Matrices.

2. Multi-Class 8-Category Scam Classifier (`ml/artifacts/scamshield_category_model.joblib`):
   - Predicts probabilities across all 8 scam categories:
     Banking fraud, UPI fraud, OTP theft, Phishing, Job scams,
     Lottery scams, Investment scams, Delivery scams
   - Evaluated on a Stratified 80/20 Hold-Out Test Set (Macro F1, Accuracy, Confusion Matrix).

Leakage prevention guarantees:
- Exact duplicate messages removed BEFORE splitting.
- TfidfVectorizer / FeatureUnion fitted strictly inside sklearn Pipeline.
- Model selection based strictly on 5-fold Stratified CV F1 on the training set.
"""

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

os.environ.setdefault(
    "MPLCONFIGDIR",
    str(Path(__file__).resolve().parent.parent / "artifacts" / ".mplconfig"),
)

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from preprocess import clean_text  # noqa: E402

ROOT_DIR = SRC_DIR.parent
UCI_RAW_PATH = ROOT_DIR / "data" / "raw" / "SMSSpamCollection"
MODERN_PATH = ROOT_DIR / "data" / "processed" / "modern_scam_templates.csv"
ARTIFACTS_DIR = ROOT_DIR / "artifacts"

BINARY_MODEL_PATH = ARTIFACTS_DIR / "scamshield_model.joblib"
CATEGORY_MODEL_PATH = ARTIFACTS_DIR / "scamshield_category_model.joblib"
METRICS_PATH = ARTIFACTS_DIR / "metrics.json"
CM_PLOT_PATH = ARTIFACTS_DIR / "confusion_matrices.png"
CAT_CM_PLOT_PATH = ARTIFACTS_DIR / "category_confusion_matrix.png"

RANDOM_STATE = 42


def make_text_features() -> FeatureUnion:
    """Combine word n-grams (phrases) and character n-grams (obfuscation/typos)."""
    return FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=1,
                    max_df=0.95,
                    sublinear_tf=True,
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    min_df=2,
                    max_df=0.95,
                    sublinear_tf=True,
                ),
            ),
        ]
    )


def load_combined_dataset() -> pd.DataFrame:
    if not UCI_RAW_PATH.exists():
        raise FileNotFoundError(
            f"UCI dataset not found at {UCI_RAW_PATH}. Run `python ml/src/download_data.py` first."
        )

    uci = pd.read_csv(
        UCI_RAW_PATH,
        sep="\t",
        header=None,
        names=["raw_label", "message"],
        encoding="utf-8",
        quoting=3,
    )
    uci = uci.dropna(subset=["raw_label", "message"]).copy()
    uci["raw_label"] = uci["raw_label"].astype(str).str.strip().str.lower()
    uci["message"] = uci["message"].astype(str).str.strip()
    uci = uci[uci["raw_label"].isin({"ham", "spam"})].copy()
    uci["label"] = uci["raw_label"].map({"ham": 0, "spam": 1}).astype(int)
    uci["category"] = np.where(uci["label"] == 1, "General Spam", "Safe")
    uci["source"] = "uci_sms"
    uci = uci[["label", "category", "message", "source"]]

    frames = [uci]
    if MODERN_PATH.exists():
        modern = pd.read_csv(MODERN_PATH)
        modern = modern[["label", "category", "message", "source"]].copy()
        modern["label"] = modern["label"].astype(int)
        modern["message"] = modern["message"].astype(str).str.strip()
        frames.append(modern)
    else:
        print("Warning: modern_scam_templates.csv not found; training on UCI only.")

    df = pd.concat(frames, ignore_index=True)
    raw_count = len(df)
    df = df[df["message"] != ""].drop_duplicates(subset=["message"], keep="first").reset_index(drop=True)
    dups_removed = raw_count - len(df)

    df["clean_message"] = df["message"].apply(clean_text)
    df = df[df["clean_message"] != ""].reset_index(drop=True)

    print("=== Combined Dataset Summary ===")
    print(f"Total rows before dedup : {raw_count}")
    print(f"Duplicates removed      : {dups_removed}")
    print(f"Final usable rows       : {len(df)}")
    print(f"Sources                 : {df['source'].value_counts().to_dict()}")
    print(f"Labels (0=Safe, 1=Scam) : {df['label'].value_counts().sort_index().to_dict()}\n")
    return df


def train_binary_models(df: pd.DataFrame) -> Dict[str, Any]:
    print("=== Training Model 1: Binary Scam Detector (Word + Char TF-IDF) ===")
    X = df["clean_message"].values
    y = df["label"].values
    sources = df["source"].values

    X_train, X_test, y_train, y_test, _s_train, s_test = train_test_split(
        X,
        y,
        sources,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    candidates = {
        "Logistic Regression": Pipeline(
            [
                ("features", make_text_features()),
                (
                    "clf",
                    LogisticRegression(
                        C=3.0,
                        max_iter=1000,
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        ),
        "Multinomial Naive Bayes": Pipeline(
            [
                ("features", make_text_features()),
                ("clf", MultinomialNB(alpha=0.15)),
            ]
        ),
        "Linear SVM (Calibrated)": Pipeline(
            [
                ("features", make_text_features()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        estimator=LinearSVC(
                            C=1.0,
                            class_weight="balanced",
                            random_state=RANDOM_STATE,
                        ),
                        cv=5,
                        method="sigmoid",
                    ),
                ),
            ]
        ),
    }

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    results: Dict[str, Any] = {}
    fitted: Dict[str, Pipeline] = {}

    uci_mask = s_test == "uci_sms"

    for name, pipe in candidates.items():
        cv_f1 = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1", n_jobs=1)
        pipe.fit(X_train, y_train)
        y_pred = pipe.predict(X_test)
        y_prob = pipe.predict_proba(X_test)[:, 1]

        cm = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel()

        # Separate real UCI subset metrics for full transparency
        uci_f1 = float(f1_score(y_test[uci_mask], y_pred[uci_mask], zero_division=0))
        uci_acc = float(accuracy_score(y_test[uci_mask], y_pred[uci_mask]))

        results[name] = {
            "cv_f1_mean": round(float(cv_f1.mean()), 4),
            "cv_f1_std": round(float(cv_f1.std()), 4),
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
            "uci_only_accuracy": round(uci_acc, 4),
            "uci_only_f1": round(uci_f1, 4),
            "confusion_matrix": {
                "matrix": cm.tolist(),
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp),
            },
        }
        fitted[name] = pipe

        print(f"--- {name} ---")
        print(f"  5-Fold CV F1       : {cv_f1.mean():.4f} +/- {cv_f1.std():.4f}")
        print(f"  Combined Test Acc  : {results[name]['accuracy']:.4f} | F1={results[name]['f1_score']:.4f} | AUC={results[name]['roc_auc']:.4f}")
        print(f"  Combined P / R     : P={results[name]['precision']:.4f} | R={results[name]['recall']:.4f}")
        print(f"  UCI-Only Test      : Acc={uci_acc:.4f} | F1={uci_f1:.4f}")
        print(f"  Confusion Matrix   : [TN={tn}, FP={fp}, FN={fn}, TP={tp}]\n")

    best_name = max(
        results.keys(),
        key=lambda n: (results[n]["cv_f1_mean"], results[n]["f1_score"], results[n]["roc_auc"]),
    )
    best_model = fitted[best_name]

    bundle = {
        "model_name": best_name,
        "pipeline": best_model,
        "labels": {0: "Safe", 1: "Scam"},
        "metrics": results[best_name],
        "dataset": {
            "sources": df["source"].value_counts().to_dict(),
            "total_deduplicated_rows": int(len(df)),
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
            "uci_test_rows": int(uci_mask.sum()),
        },
    }
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, BINARY_MODEL_PATH)

    # Save binary confusion matrix plot
    fig, axes = plt.subplots(1, len(results), figsize=(15, 4.5))
    for ax, (name, metrics) in zip(axes, results.items()):
        cm = np.array(metrics["confusion_matrix"]["matrix"])
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            cbar=False,
            xticklabels=["Safe", "Scam"],
            yticklabels=["Safe", "Scam"],
            ax=ax,
        )
        suffix = " (Selected)" if name == best_name else ""
        ax.set_title(f"{name}{suffix}\nF1={metrics['f1_score']:.3f} | AUC={metrics['roc_auc']:.3f}")
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
    plt.tight_layout()
    plt.savefig(CM_PLOT_PATH, dpi=150)
    plt.close()

    print(f"Best Binary Model Selected: {best_name} -> {BINARY_MODEL_PATH}\n")
    return {
        "best_model": best_name,
        "selection_criterion": "Highest 5-fold Stratified CV F1-score on training set",
        "dataset": bundle["dataset"],
        "models": results,
    }


def train_category_model(df: pd.DataFrame) -> Dict[str, Any]:
    print("=== Training Model 2: 8-Category Scam Classifier (ML) ===")
    cat_df = df[(df["label"] == 1) & (df["category"] != "General Spam")].copy()
    if len(cat_df) < 40:
        print("Not enough categorized rows to train category classifier.")
        return {}

    X = cat_df["clean_message"].values
    y = cat_df["category"].values
    classes = sorted(cat_df["category"].unique().tolist())

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    pipe = Pipeline(
        [
            ("features", make_text_features()),
            (
                "clf",
                CalibratedClassifierCV(
                    estimator=LinearSVC(C=1.0, class_weight="balanced", random_state=RANDOM_STATE),
                    cv=3,
                    method="sigmoid",
                ),
            ),
        ]
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    cv_macro_f1 = cross_val_score(pipe, X_train, y_train, cv=cv, scoring="f1_macro", n_jobs=1)

    pipe.fit(X_train, y_train)
    y_pred = pipe.predict(X_test)

    acc = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    report = classification_report(y_test, y_pred, labels=classes, output_dict=True, zero_division=0)

    print(f"Categories ({len(classes)})   : {classes}")
    print(f"Train / Test rows  : {len(X_train)} / {len(X_test)}")
    print(f"5-Fold CV Macro F1 : {cv_macro_f1.mean():.4f} +/- {cv_macro_f1.std():.4f}")
    print(f"Hold-Out Test Acc  : {acc:.4f}")
    print(f"Hold-Out Macro F1  : {macro_f1:.4f}\n")

    bundle = {
        "model_name": "Linear SVM (Calibrated, Word+Char TF-IDF)",
        "pipeline": pipe,
        "classes": classes,
        "metrics": {
            "cv_macro_f1_mean": round(float(cv_macro_f1.mean()), 4),
            "cv_macro_f1_std": round(float(cv_macro_f1.std()), 4),
            "accuracy": round(acc, 4),
            "macro_f1": round(macro_f1, 4),
            "train_rows": int(len(X_train)),
            "test_rows": int(len(X_test)),
        },
    }
    joblib.dump(bundle, CATEGORY_MODEL_PATH)

    fig, ax = plt.subplots(figsize=(9, 7))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Purples",
        cbar=False,
        xticklabels=classes,
        yticklabels=classes,
        ax=ax,
    )
    ax.set_title(f"8-Category Scam Classifier\nHold-Out Acc={acc:.3f} | Macro F1={macro_f1:.3f}")
    ax.set_xlabel("Predicted Category")
    ax.set_ylabel("Actual Category")
    plt.xticks(rotation=35, ha="right")
    plt.yticks(rotation=0)
    plt.tight_layout()
    plt.savefig(CAT_CM_PLOT_PATH, dpi=150)
    plt.close()

    print(f"Saved Category Model -> {CATEGORY_MODEL_PATH}")
    print(f"Saved Category Plot  -> {CAT_CM_PLOT_PATH}\n")
    return {
        **bundle["metrics"],
        "classes": classes,
        "per_class_f1": {c: round(float(report[c]["f1-score"]), 4) for c in classes},
    }


def main() -> None:
    df = load_combined_dataset()
    binary_summary = train_binary_models(df)
    category_summary = train_category_model(df)

    full_metrics = {
        **binary_summary,
        "category_classifier": category_summary,
    }
    METRICS_PATH.write_text(json.dumps(full_metrics, indent=2), encoding="utf-8")
    print(f"Saved complete metrics JSON -> {METRICS_PATH}")


if __name__ == "__main__":
    main()
