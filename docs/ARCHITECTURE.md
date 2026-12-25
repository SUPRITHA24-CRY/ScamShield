# ScamShield AI — Architecture & Design Documentation

## System Overview

ScamShield AI separates offline ML training, real-time API inference, static URL inspection, optional MongoDB persistence, and the React dashboard into clean layers.

```mermaid
flowchart LR
    U["User (React + Vite UI)"] -->|POST /analyze, /analyze-url| API["FastAPI Backend"]
    API --> LANG["Script & Language Detector\n(EN / HI / KN / Unsupported)"]
    LANG -->|English| ML["Scikit-learn Pipeline\n(TF-IDF + Calibrated Linear SVM)"]
    LANG -->|Hindi / Kannada| LEX["Multilingual Lexicon &\nHeuristic Engine"]
    API --> CAT["8-Category Classifier &\nWarning Indicator Extractor"]
    API --> URL["Offline Lexical URL Analyzer\n(No HTTP / DNS requests)"]
    ML --> RES["Unified Risk Score (0-100)\n& Confidence Score (0-100%)"]
    LEX --> RES
    CAT --> RES
    URL --> RES
    RES -->|Best-effort async write| DB[("MongoDB\n(users, scan_history, detection_stats)")]
    RES -->|JSON response| U
```

## Key Design Decisions

1. **Leak-Free ML Pipeline (`ml/src/train.py`):** Exact duplicate SMS rows (414) are removed *before* the stratified 80/20 split, and `TfidfVectorizer` is fitted strictly inside each `sklearn.pipeline.Pipeline` during 5-fold cross-validation and final training.
2. **Honest Multilingual Routing (`backend/app/services/multilingual.py`):** Because the trained ML model is English-only, Hindi and Kannada messages are evaluated with transparent lexicon/heuristic rules and return `scam_probability: null`. Unsupported scripts are explicitly flagged as `Unsupported`.
3. **Offline URL Security (`backend/app/services/url_analyzer.py`):** `urllib.parse` and a bundled Public Suffix List extract the hostname, subdomain, registered domain, and public suffix without network access. Exact configured-host matches remain only one signal; lexical checks also cover lookalike brands, shorteners, raw IP hosts, `@` obfuscation, punycode, suspicious paths/TLDs, and invalid schemes. Verdicts distinguish invalid, suspicious, high-risk, and likely legitimate URLs. The backend never opens, visits, executes, downloads from, or DNS-resolves submitted URLs.
4. **Resilient Persistence (`backend/app/db/mongodb.py`):** Uses a 30-second circuit-breaker cooldown when MongoDB is unreachable so `/analyze` stays fast (~10–35 ms) instead of blocking on connection timeouts.
5. **Privacy-First Logging:** Server logs record only a 12-character SHA-256 hash prefix, length, language code, category, verdict, risk score, and latency—never raw messages, passwords, or full URL query strings.
