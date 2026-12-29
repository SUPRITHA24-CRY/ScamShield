# 🛡️ ScamShield AI — Intelligent Scam Message, URL & QR Detector

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat-square&logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?style=flat-square&logo=react&logoColor=black)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-TF--IDF%20%2B%20Linear%20SVM-F7931E?style=flat-square&logo=scikitlearn&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB-Optional%20w%2F%20Fallback-47A248?style=flat-square&logo=mongodb&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED?style=flat-square&logo=docker&logoColor=white)

**ScamShield AI** is a full-stack cybersecurity web app that detects fraudulent SMS, WhatsApp messages, OTP theft, UPI/banking fraud, fake lottery alerts, job/task scams, investment scams, delivery scams, **real-world Indian & global scam scripts**, **malicious QR codes**, and **suspicious URLs**. It combines **TF-IDF + Scikit-learn**, **real-world threat heuristics**, **offline lexical URL & QR/UPI inspection**, **client-side OCR (`tesseract.js`)**, **elderly-friendly Simple Mode**, a **Chrome/Edge MV3 browser extension**, and a **dark-mode React + Vite PWA dashboard**.

---

## ✨ Key Features

### Threat Detection & Analysis
- **8-Category ML Scam Classification:** `Banking fraud`, `UPI fraud`, `OTP theft`, `Phishing`, `Job scams`, `Lottery scams`, `Investment scams`, and `Delivery scams` (plus a false-positive guard for legitimate *"do not share OTP"* bank SMS).
- **Real-World Scam Detectors (`backend/app/services/real_world_threats.py`):**
  - **Digital Arrest / Authority Impersonation** — Flags fake CBI / Cyber Cell / ED / NCB / FedEx / customs / TRAI video-call arrest & safe-account transfer scripts with a *"Digital Arrest Does NOT Exist"* reality check.
  - **Malicious APK & Remote-Access App Alerts** — Detects `.apk` lures (`Wedding_Invite.apk`, `Challan.apk`, KYC/electricity APKs) and screen-sharing apps (`AnyDesk`, `TeamViewer`, `QuickSupport`, etc.) with Android recovery steps.
  - **Part-Time Task / Review-Rating Scams** — Catches Telegram/WhatsApp *"like videos / rate hotels / prepaid task"* traps and explains why scammers pay small rewards first.
  - **Fake Loan App / Sextortion / Blackmail Threats** — Flags contact-list harassment and extortion lures with a calm anti-panic checklist and the **RBI Sachet Portal** link.
  - **USSD Call-Forwarding (`*401*` / `*21*` / `*67*`) & WhatsApp 6-Digit Hijack** — Alerts victims and instructs them to dial **`##002#`** to cancel call forwarding.
  - **Rental / PG / Advance-Fee & Family Impersonation / eSIM Swap** — Catches *"refundable gate pass before visit"* and *"Hi mom, new number + urgent money"* scams.
  - **Fake Helpline Phone Extractor + Official Directory** — Extracts Indian 10-digit mobile numbers, flags personal numbers posing as bank/utility/police support, and displays real toll-free helplines (SBI, HDFC, ICICI, Axis, Kotak, India Post, Electricity `1912`, Sanchar Saathi Chakshu, Cyber Crime `1930`).
- **Screenshot / OCR Scanning (`tesseract.js`):** Upload a JPG, PNG, or WebP screenshot of a suspicious message (supports English, Hindi, and Kannada OCR) with client-side contrast preprocessing and OCR confidence reporting.
- **Offline QR Code & UPI Scam Scanner (`jsqr`):** Decode QR images locally in your browser without ever opening links or payment apps:
  - Parses `upi://pay` / `upi://collect` payloads (`pa`, `pn`, `am`, `cu`, `tn`, `tr`, `mc`) and flags refund/cashback/KYC/PIN/collect lures, impersonation handles, and high pre-filled amounts.
  - Automatically routes URL QRs → `/analyze-url`, SMS/text QRs → `/analyze`, and flags open `WIFI:` QRs.
- **Offline Lexical URL Analyzer:** Detects lookalike/typosquatting domains (`paypa1.com`, `hdfcbank-kyc-update.xyz`), URL shorteners (`bit.ly`, `tinyurl.com`), raw IP hosts, `@` obfuscation, punycode (`xn--`), dangerous schemes (`javascript:`), and suspicious paths/TLDs — **without ever visiting, fetching, or executing any URL**.
- **Honest Multilingual Support:**
  - **English:** Trained Scikit-learn ML models (`Word+Char TF-IDF + Calibrated Linear SVM`) + category, real-world threat & URL heuristics.
  - **Hindi** (Devanagari & Hinglish) & **Kannada** (Unicode & Kanglish): Transparent lexicon & heuristic rules (sets `scam_probability: null` since the ML model is English-only).
  - **Unsupported languages/scripts:** Honestly reports `Unsupported` instead of faking predictions.

### Safety, UX & Ecosystem
- **Elderly-Friendly "Simple Mode" + Read Aloud + Ask Family:** One-click toggle between **Detailed** and **Simple** views with plain-language rules in **English / हिन्दी / ಕನ್ನಡ**, built-in browser **Read Aloud** (`SpeechSynthesis`), and a 1-tap **"Ask Family on WhatsApp"** button (with OTPs auto-redacted).
- **One-Click "Report / Next Steps" Action Card:** Category-specific recovery steps, priority badge (`CRITICAL` / `HIGH` / `MEDIUM` / `LOW`), direct links (**Call 1930**, **cybercrime.gov.in**, **Sanchar Saathi Chakshu**, **Google Safe Browsing**), **Copy Complaint Summary** (auto-redacts 6-digit OTPs), and **Download PDF Report**.
- **Explainable AI & Feedback:** Highlights suspicious keywords, separates **`risk_score` (0–100)** from **`confidence_score` (0–100%)** and **`scam_probability` (ML)**, and captures user feedback/corrections.
- **Browser Extension (Chrome / Edge MV3):** Scan selected text or pasted URLs from the popup or right-click **Analyze with ScamShield** context menu (`browser-extension/`).
- **PWA & Admin Dashboard:** Installable Progressive Web App (`manifest.webmanifest`, `sw.js`) plus an `AdminPage` view for scan & feedback stats.
- **Privacy-First MongoDB Persistence:** Optional collections (`users`, `scan_history`, `detection_stats`) with `scrypt` salted password hashing and a 30-second circuit breaker so the app runs cleanly with browser-local history when MongoDB is offline.

---

## 📸 Screenshots & Visuals

| Confusion Matrix (Real Hold-Out Test Set) |
| :---: |
| ![Model Confusion Matrices](ml/artifacts/confusion_matrices.png) |

| 8-Category Confusion Matrix |
| :---: |
| ![Category Confusion Matrix](ml/artifacts/category_confusion_matrix.png) |

---

## 🗂️ Project Structure

```text
ScamShield/
├── backend/
│   ├── app/
│   │   ├── core/security.py             # scrypt hashing, HMAC tokens, PII redaction
│   │   ├── db/mongodb.py                # Async Motor client + circuit-breaker fallback
│   │   ├── services/
│   │   │   ├── ml_service.py            # ML + multilingual + real-world + URL orchestration
│   │   │   ├── multilingual.py          # Script detection & 8-category analyzer
│   │   │   ├── real_world_threats.py    # Digital arrest, APK, task, hijack, blackmail, fake helplines
│   │   │   └── url_analyzer.py          # Offline lexical & lookalike URL checker
│   │   ├── config.py                    # Environment variable configuration
│   │   ├── schemas.py                   # Pydantic v2 request/response models
│   │   └── main.py                      # FastAPI routes, CORS, error handling
│   ├── tests/
│   │   ├── full_audit.py                # Comprehensive audit script
│   │   ├── qa_e2e.py                    # End-to-end QA suite
│   │   ├── test_feedback.py             # Feedback endpoint tests
│   │   ├── test_message_analyzer.py     # Message analyzer tests
│   │   ├── test_url_analyzer.py         # URL analyzer tests
│   │   └── verify_features.py           # 17-check category/multilingual/URL suite
│   ├── Dockerfile
│   ├── .env.example
│   └── requirements.txt
├── frontend/
│   ├── public/                          # PWA manifest, icon.svg, sw.js
│   ├── src/
│   │   ├── api/client.js                # FastAPI client wrapper
│   │   ├── components/
│   │   │   ├── HighlightedMessage.jsx   # Safe keyword highlighting
│   │   │   ├── HistoryPanel.jsx         # Remote + local scan history
│   │   │   ├── Navbar.jsx               # Navigation + live API status badge
│   │   │   ├── ResultsDashboard.jsx     # Verdict, Simple Mode, Read Aloud, Reality Checks, Action Card
│   │   │   ├── RiskGauge.jsx            # Animated SVG risk score gauge
│   │   │   ├── ScanningOverlay.jsx      # Scanning state indicator
│   │   │   └── Shield3D.jsx             # 3D homepage shield graphic
│   │   ├── pages/
│   │   │   ├── HomePage.jsx
│   │   │   ├── AnalyzePage.jsx          # Message + OCR, URL (offline), QR Code Scanner tabs
│   │   │   ├── AdminPage.jsx            # Detection & feedback analytics dashboard
│   │   │   └── AboutPage.jsx
│   │   ├── utils/
│   │   │   ├── actionGuide.js           # Category-based recovery actions & complaint summary
│   │   │   ├── history.js               # Redacted localStorage fallback history
│   │   │   ├── qrScanner.js             # Local jsQR decoder + UPI/Wi-Fi/URL/SMS inspector
│   │   │   └── report.js                # PDF report generator (jsPDF)
│   │   ├── App.jsx
│   │   ├── index.css                    # Responsive dark cybersecurity design system
│   │   └── main.jsx
│   ├── Dockerfile
│   ├── .env.example
│   ├── package.json
│   └── vite.config.js
├── browser-extension/                   # Chrome/Edge Manifest V3 extension
│   ├── manifest.json
│   ├── background.js
│   ├── popup.html / popup.css / popup.js
│   └── README.md
├── ml/
│   ├── src/
│   │   ├── build_dataset.py
│   │   ├── download_data.py             # Downloads UCI SMS Spam Collection
│   │   ├── preprocess.py                # Entity token normalization & signal extraction
│   │   ├── train.py                     # Leak-free CV, comparison, joblib export
│   │   └── predict.py                   # Standalone CLI & reusable prediction module
│   ├── data/                            # Raw & processed datasets
│   ├── artifacts/                       # Saved models, metrics.json, confusion matrices
│   └── requirements.txt
├── docs/ARCHITECTURE.md
├── docker-compose.yml                   # MongoDB + FastAPI (8001) + Vite (5173)
├── requirements.txt                     # Combined Python requirements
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

When running locally (recommended port **`8001`** to match `docker-compose.yml` and the browser extension), interactive OpenAPI docs are served at **`http://127.0.0.1:8001/docs`**.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Backend, ML model, and MongoDB connection status |
| `POST` | `/analyze` | Analyze a message (`{ "message": "...", "source": "sms" }`), including real-world threat checks, phone extraction, and official helplines |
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

## 💻 Run Locally on Windows (Recommended)

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & **npm**
- *(Optional)* **MongoDB** local server or MongoDB Atlas URI

### 1. Clone & Set Up Python Environment
```powershell
git clone https://github.com/SUPRITHA24-CRY/ScamShield.git
cd ScamShield

python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
```

### 2. Configure Environment Variables
```powershell
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env
```
Set `VITE_API_BASE_URL=http://127.0.0.1:8001` in `frontend\.env` so it matches both `docker-compose.yml` and the browser extension.  
*(Optional)* Edit `backend\.env` with your `MONGO_URI` and a strong random `SECRET_KEY`. If MongoDB is not running, ScamShield AI automatically falls back to browser-local history.

### 3. (Optional) Re-download Dataset & Retrain Models
```powershell
.\.venv\Scripts\python.exe ml\src\download_data.py
.\.venv\Scripts\python.exe ml\src\train.py
```

### 4. Start the FastAPI Backend (Terminal 1)
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8001
```

### 5. Install & Start the React Frontend (Terminal 2)
```powershell
npm --prefix frontend install
npm --prefix frontend run dev
```
Open **`http://localhost:5173`** in your browser. The **API Live** badge in the top-right navbar confirms the frontend is connected to FastAPI on port `8001`.

### 6. (Optional) Load the Browser Extension
1. With the backend running on `http://127.0.0.1:8001`, open `chrome://extensions` or `edge://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `browser-extension/` folder.
4. Paste text/URLs into the popup or right-click selected text → **Analyze with ScamShield**.

---

## 🐳 Run with Docker Compose

Prerequisite: Docker Desktop with Docker Compose enabled.

```powershell
docker compose up --build
```
- **Frontend:** `http://localhost:5173`
- **Backend API & Docs:** `http://127.0.0.1:8001/docs`
- MongoDB data persists in the named volume `scamshield-mongo-data`. Stop with `Ctrl+C` or `docker compose down`.

---

## 🧪 Running Automated Tests & Build Checks

```powershell
# Feature verification (8 categories, multilingual, URL lookalikes) — 17/17 checks
.\.venv\Scripts\python.exe backend\tests\verify_features.py

# Frontend production build check
npm --prefix frontend run build

# End-to-end QA suite (with FastAPI running on port 8001)
$env:QA_BASE_URL = "http://127.0.0.1:8001"
.\.venv\Scripts\python.exe backend\tests\qa_e2e.py
```

---

## 🔒 Security & Privacy Guarantees

- **No plaintext passwords:** `scrypt` with per-user 16-byte cryptographic salt.
- **No sensitive message logging:** Logs contain only a 12-char SHA-256 hash prefix, length, category, score, and latency.
- **OTP redaction in shares/summaries:** Copyable complaint summaries and WhatsApp family-share links auto-redact 6-digit OTPs.
- **No URL fetching or QR execution:** All URL, QR, and UPI checks run strictly offline as local parsing/lexical analysis.
- **No secrets in Git:** `.env` files, virtualenvs, `node_modules`, and sensitive configs are excluded via `.gitignore`.
- **Probabilistic disclaimer:** A `Safe` verdict is never presented as a guarantee—users are reminded to verify unexpected links, OTPs, and payment requests independently.

---

## 🚀 Future Enhancements

- Train dedicated multilingual ML models (e.g., IndicBERT / multilingual datasets) for Hindi and Kannada classification.
- Add fake payment screenshot checks (12-digit UTR format validation & *"check your bank statement first"* warning).
- Add live warning badges on suspicious links in Gmail Web / WhatsApp Web inside the browser extension.
- Add rate limiting (`slowapi`), refresh tokens, and an active-learning review queue in `AdminPage` powered by `/feedback`.
- Add Android **Web Share Target API** support to the PWA manifest for one-tap mobile scanning.

---

## ⚠️ Disclaimer

ScamShield AI is an educational cybersecurity/ML project. Always verify suspicious financial, account, legal, or OTP messages directly with the official organization or helpline (**1930** / [cybercrime.gov.in](https://cybercrime.gov.in) in India).
