# 🛡️ ScamShield AI — Intelligent Scam Message Detector

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-TF--IDF%20%2B%20Linear%20SVM-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Optional%20w%2F%20Fallback-47A248?style=flat-square&logo=mongodb&logoColor=white)

**ScamShield AI** is a full-stack cybersecurity web application that detects fraudulent SMS, WhatsApp messages, OTP theft, UPI/banking fraud, fake lottery alerts, job scams, investment scams, delivery scams, and suspicious URLs using **TF-IDF + Scikit-learn**, **explainable heuristics**, **offline lexical URL inspection**, and a **dark-mode React + Vite dashboard**.

---

## ✨ Key Features

- **8-Category Scam Classification:** `Banking fraud`, `UPI fraud`, `OTP theft`, `Phishing`, `Job scams`, `Lottery scams`, `Investment scams`, and `Delivery scams` (plus a false-positive guard for legitimate *"do not share OTP"* bank SMS).
- **Explainable AI:** Highlights suspicious keywords/phrases safely in the UI, provides structured `warning_indicators` (`high` / `medium` / `low`), and clearly separates **`risk_score` (0–100)** from **`confidence_score` (0–100%)** and **`scam_probability` (ML)**.
- **Offline Lexical URL Analyzer:** Parses hostnames and public suffixes offline, detects lookalike/typosquatting domains (`paypa1.com`, `sbi-kyc-update.example`), URL shorteners (`bit.ly`, `tinyurl.com`), raw IP hosts, `@` obfuscation, punycode (`xn--`), dangerous schemes (`javascript:`), and suspicious paths/TLDs. Exact configured hostname matches are one signal, not a guarantee. Verdicts distinguish invalid, suspicious, high-risk, and likely legitimate URLs — **without ever visiting, fetching, or executing any URL**.
- **Honest Multilingual Support:**
  - **English:** Trained Scikit-learn ML model (`TF-IDF + Calibrated Linear SVM`) + category & URL heuristics.
  - **Hindi** (Devanagari & Hinglish) & **Kannada** (Unicode & Kanglish): Transparent lexicon & heuristic rules (explicitly sets `scam_probability: null` since the ML model is English-only).
  - **Unsupported languages/scripts:** Honestly reports `Unsupported` instead of faking predictions.
- **Privacy-First MongoDB Persistence:** Optional collections (`users`, `scan_history`, `detection_stats`) with `scrypt` salted password hashing, OTP/phone/email redaction, and a 30-second circuit breaker so the app runs cleanly (~10–35 ms) even when MongoDB is offline.

---

## 📸 Screenshots & Visuals

| Confusion Matrix (Real Hold-Out Test Set) |
| :---: |
| ![Model Confusion Matrices](ml/artifacts/confusion_matrices.png) |

> **Portfolio Tip:** Add your live app screenshots to `docs/screenshots/` after launching the app locally and link them below:
> - `docs/screenshots/home.png` — Home Page (Dark Cybersecurity Theme)
> - `docs/screenshots/analyzer-scam.png` — Scam Analysis Result Dashboard & Risk Gauge
> - `docs/screenshots/url-analyzer.png` — Offline Lookalike URL Analysis
> - `docs/screenshots/history.png` — Scan History (MongoDB / Local Fallback)

---

## 🗂️ Project Structure

```text
scamshield-ai/
├── backend/
│   ├── app/
│   │   ├── core/security.py          # scrypt hashing, HMAC tokens, PII redaction
│   │   ├── db/mongodb.py             # Async Motor client + circuit-breaker fallback
│   │   ├── services/
│   │   │   ├── ml_service.py         # ML + multilingual + URL orchestration
│   │   │   ├── multilingual.py       # Script detection & 8-category analyzer
│   │   │   └── url_analyzer.py       # Offline lexical & lookalike URL checker
│   │   ├── config.py                 # Environment variable configuration
│   │   ├── schemas.py                # Pydantic v2 request/response models
│   │   └── main.py                   # FastAPI routes, CORS, error handling
│   ├── tests/
│   │   ├── qa_e2e.py                 # 45-check end-to-end QA suite
│   │   └── verify_features.py        # 17-check category/multilingual/URL suite
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── api/client.js             # FastAPI client wrapper
│   │   ├── components/               # Navbar, RiskGauge, ResultsDashboard, HistoryPanel
│   │   ├── pages/                    # HomePage, AnalyzePage, AboutPage
│   │   ├── utils/history.js          # Redacted localStorage fallback history
│   │   ├── App.jsx
│   │   └── index.css                 # Responsive dark cybersecurity design system
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
├── ml/
│   ├── src/
│   │   ├── download_data.py          # Downloads UCI SMS Spam Collection
│   │   ├── preprocess.py             # Entity token normalization & signal extraction
│   │   ├── train.py                  # Leak-free CV, comparison, joblib export
│   │   └── predict.py                # Standalone CLI & reusable prediction module
│   ├── artifacts/                    # Saved model, metrics.json, confusion_matrices.png
│   └── requirements.txt
├── docs/ARCHITECTURE.md
├── requirements.txt                  # Combined Python requirements
├── .gitignore
└── README.md
```

---

## 🤖 ML Architecture, Dataset & Real Evaluation

### Dataset
- **Source:** [UCI SMS Spam Collection](https://archive.ics.uci.edu/dataset/228/sms+spam+collection)
- **Attribution:** Almeida, T. & Hidalgo, J. (2011). *SMS Spam Collection* [Dataset]. UCI Machine Learning Repository. [DOI: 10.24432/C5CC84](https://doi.org/10.24432/C5CC84). Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- **Raw rows:** `5,574` (`0` nulls)
- **Leakage prevention:** `414` exact duplicate messages and `2` empty cleaned rows were removed **before** splitting.
- **Final usable rows:** `5,158` (`Safe`: `4,516` / `87.55%`, `Scam`: `642` / `12.45%`)
- **Split:** Stratified 80/20 (`Train`: `4,126`, `Test`: `1,032`, `random_state=42`).

### Preprocessing & Pipeline
1. Lowercasing and entity normalization (`urltoken`, `emailtoken`, `currencytoken`, `phonetoken`, `numtoken`) so the model generalizes beyond specific phone numbers or URLs.
2. `TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_df=0.95, sublinear_tf=True)` fitted **strictly inside each `Pipeline`** during cross-validation and training.

### Verified Model Benchmark (Hold-Out Test Set)

| Model | 5-Fold CV F1 (Train) | Accuracy | Precision | Recall | F1-Score | Confusion Matrix (TN / FP / FN / TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | 0.9465 ± 0.0162 | 0.9922 | 0.9762 | **0.9609** | **0.9685** | 901 / 3 / 5 / 123 |
| Multinomial Naive Bayes | 0.9457 ± 0.0139 | 0.9874 | **0.9915** | 0.9062 | 0.9469 | 903 / 1 / 12 / 116 |
| **Linear SVM (Calibrated)** *(Selected)* | **0.9509 ± 0.0131** | **0.9922** | 0.9839 | 0.9531 | 0.9683 | 902 / 2 / 6 / 122 |

> Selection criterion: Highest 5-fold Stratified CV F1-score on the training set (avoiding test-set selection leakage).

---

## 🔌 API Endpoints

Interactive OpenAPI docs are served at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Backend, ML model, and MongoDB connection status |
| `POST` | `/analyze` | Analyze a message (`{ "message": "...", "source": "sms" }`) |
| `POST` | `/analyze-url` | Offline lexical URL inspection (`{ "url": "..." }`) |
| `GET` | `/history` | Fetch recent scans (returns `db_available: false` if DB offline) |
| `DELETE` | `/history/{scan_id}` | Delete a single scan record |
| `DELETE` | `/history` | Clear scan history for the current user/scope |
| `GET` | `/stats` | Detection statistics (total, verdict counts, category & language breakdowns) |
| `POST` | `/feedback` | Submit a verdict rating/correction (does not include analyzed message text) |
| `GET` | `/feedback/stats` | Aggregate feedback totals without exposing individual feedback |
| `POST` | `/auth/register` | Register account (minimal PII, `scrypt` hashed password) |
| `POST` | `/auth/login` | Login and receive signed HMAC-SHA256 bearer token |

---

## 💻 Run Locally on Windows (Step-by-Step)

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & **npm**
- *(Optional)* **MongoDB** local server or MongoDB Atlas URI

### 1. Clone & Set Up Python Environment
```powershell
git clone <your-repo-url>
cd "Scam Sheild"

python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Configure Environment Variables (No Real Secrets Committed)
```powershell
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```
Edit `backend\.env` with your own `MONGO_URI` and a strong random `SECRET_KEY`. If MongoDB is not running, ScamShield AI will automatically continue with browser-local history fallback.

### 3. (Optional) Re-download Dataset & Retrain the Model
```powershell
.\.venv\Scripts\python.exe ml\src\download_data.py
.\.venv\Scripts\python.exe ml\src\train.py
```

### 4. Start the FastAPI Backend (Terminal 1)
```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### 5. Install & Start the React Frontend (Terminal 2)
```powershell
cd frontend
npm install
npm run dev
```
Open **`http://localhost:5173`** in your browser. The **API Live** badge in the top-right navbar confirms the frontend is connected to FastAPI.

### Run with Docker Compose

Prerequisite: Docker Desktop with Docker Compose enabled.

From the repository root:

```powershell
docker compose up --build
```

Open **`http://localhost:5173`**. The API docs are at **`http://localhost:8001/docs`**. MongoDB data is kept in a named Docker volume. Stop the services with `Ctrl+C` or `docker compose down`; the named data volume is preserved.

---

## 🧪 Running Automated QA Tests

```powershell
# Feature verification (8 categories, multilingual, URL lookalikes)
.\.venv\Scripts\python.exe backend\tests\verify_features.py

# Full 45-check E2E QA suite (with FastAPI running on port 8002 or set QA_BASE_URL)
$env:QA_BASE_URL = "http://127.0.0.1:8000"
.\.venv\Scripts\python.exe backend\tests\qa_e2e.py
```

---

## 🔒 Security & Privacy Guarantees

- **No plaintext passwords:** `scrypt` with per-user 16-byte cryptographic salt.
- **No sensitive message logging:** Logs contain only a 12-char SHA-256 hash prefix, length, category, score, and latency.
- **No URL fetching/execution:** All URL checks are strictly offline string/lexical analysis.
- **No secrets in Git:** `.env` files, virtualenvs, `node_modules`, and raw datasets are excluded via `.gitignore`.
- **Probabilistic disclaimer:** A `Safe` verdict is never presented as a guarantee—users are reminded to verify unexpected links, OTPs, and payment requests independently.

---

## 🚀 Future Enhancements

- Train dedicated multilingual ML models (e.g., IndicBERT / multilingual TF-IDF datasets) for Hindi and Kannada classification.
- Add modern Indian SMS/WhatsApp scam datasets (UPI, KYC, parcel, crypto) to expand ML recall beyond the 2012 UCI dataset.
- Add an authenticated Account & Analytics dashboard tab powered by `/auth/*` and `/stats`.
- Build a browser extension and Android SMS share-target wrapper for one-tap mobile scanning.
- Add rate limiting (`slowapi`) and refresh tokens.

---

## ⚠️ Disclaimer

ScamShield AI is an educational cybersecurity/ML project. Always verify suspicious financial, account, or OTP messages directly with the official organization.
