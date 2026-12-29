import React, { useEffect, useState } from 'react'
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Link2,
  Lightbulb,
  CheckCircle2,
  Tag,
  Cpu,
  Info,
  Globe,
  Layers,
  Download,
  Copy,
  Check,
  PhoneCall,
  ExternalLink,
  QrCode,
  Volume2,
  Square,
  MessageCircle,
  Eye,
} from 'lucide-react'
import { RiskGauge } from './RiskGauge'
import { HighlightedMessage } from './HighlightedMessage'
import { submitFeedback } from '../api/client'
import { saveFeedbackLocally } from '../utils/history'
import { downloadAnalysisReport } from '../utils/report'
import { getActionGuide } from '../utils/actionGuide'

const SIMPLE_COPY = {
  en: {
    langTag: 'en-IN',
    dangerTitle: 'STOP — This looks like a scam.',
    warningTitle: 'Be Careful — Check before acting.',
    safeTitle: 'Looks Okay — Still stay cautious.',
    dangerDo: [
      'Do NOT send money, scan a QR code, or pay any fee.',
      'Do NOT share any OTP, PIN, password, or photo.',
      'Do NOT call the phone number inside this message.',
    ],
    warningDo: [
      'Pause and verify using the official app or bank card number.',
      'Never share an OTP or UPI PIN with anyone.',
      'Ask a trusted family member before clicking any link.',
    ],
    safeDo: [
      'No major red flags found, but always double-check unexpected requests.',
      'Never share OTPs or UPI PINs even with someone you know.',
      'When in doubt, ask a family member first.',
    ],
    sharePrefix: 'Please check this message for me before I act. ScamShield says:',
  },
  hi: {
    langTag: 'hi-IN',
    dangerTitle: 'रुकिए — यह एक धोखाधड़ी (स्कैम) लगता है।',
    warningTitle: 'सावधान — पहले जांच लें।',
    safeTitle: 'ठीक लगता है — फिर भी सावधान रहें।',
    dangerDo: [
      'पैसे न भेजें और कोई QR कोड स्कैन न करें।',
      'OTP, PIN, पासवर्ड या फोटो किसी को न दें।',
      'इस मैसेज में दिए नंबर पर कॉल न करें।',
    ],
    warningDo: [
      'आधिकारिक ऐप या बैंक नंबर से जांच करें।',
      'किसी को भी OTP या UPI PIN न बताएं।',
      'लिंक खोलने से पहले परिवार के किसी सदस्य से पूछें।',
    ],
    safeDo: [
      'कोई बड़ा खतरा नहीं मिला, पर अनजान मांग पर भरोसा न करें।',
      'OTP या UPI PIN कभी किसी से साझा न करें।',
      'शक हो तो पहले परिवार से सलाह लें।',
    ],
    sharePrefix: 'कृपया इसे देख कर बताएं कि यह असली है या स्कैम। ScamShield का नतीजा:',
  },
  kn: {
    langTag: 'kn-IN',
    dangerTitle: 'ನಿಲ್ಲಿಸಿ — ಇದು ಮೋಸ (ಸ್ಕ್ಯಾಮ್) ಎಂದು ಕಾಣುತ್ತಿದೆ.',
    warningTitle: 'ಜಾಗರೂಕರಾಗಿರಿ — ಮೊದಲು ಪರಿಶೀಲಿಸಿ.',
    safeTitle: 'ಸರಿ ಎಂದು ಕಾಣುತ್ತಿದೆ — ಆದರೂ ಎಚ್ಚರಿಕೆಯಿಂದಿರಿ.',
    dangerDo: [
      'ಹಣ ಕಳುಹಿಸಬೇಡಿ ಮತ್ತು ಯಾವುದೇ QR ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ.',
      'OTP, PIN, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಫೋಟೋ ಯಾರಿಗೂ ಕೊಡಬೇಡಿ.',
      'ಈ ಸಂದೇಶದಲ್ಲಿರುವ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಬೇಡಿ.',
    ],
    warningDo: [
      'ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ಬ್ಯಾಂಕ್ ಸಂಖ್ಯೆಯಿಂದ ಪರಿಶೀಲಿಸಿ.',
      'ಯಾರಿಗೂ OTP ಅಥವಾ UPI PIN ಹೇಳಬೇಡಿ.',
      'ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡುವ ಮೊದಲು ಕುಟುಂಬದವರನ್ನು ಕೇಳಿ.',
    ],
    safeDo: [
      'ದೊಡ್ಡ ಅಪಾಯ ಕಂಡುಬಂದಿಲ್ಲ, ಆದರೆ ಅನಿರೀಕ್ಷಿತ ವಿನಂತಿಗಳನ್ನು ಪರಿಶೀಲಿಸಿ.',
      'OTP ಅಥವಾ UPI PIN ಎಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.',
      'ಸಂಶಯವಿದ್ದರೆ ಮೊದಲು ಕುಟುಂಬದವರನ್ನು ಕೇಳಿ.',
    ],
    sharePrefix: 'ದಯವಿಟ್ಟು ಇದನ್ನು ನೋಡಿ ಇದು ನಿಜವೇ ಅಥವಾ ಮೋಸವೇ ಎಂದು ಹೇಳಿ. ScamShield ಫಲಿತಾಂಶ:',
  },
}

export function ResultsDashboard({ result, originalInput, mode = 'message' }) {
  const [feedbackChoice, setFeedbackChoice] = useState('')
  const [feedbackCorrection, setFeedbackCorrection] = useState('unsure')
  const [feedbackStatus, setFeedbackStatus] = useState('')
  const [copiedSummary, setCopiedSummary] = useState(false)
  const [simpleMode, setSimpleMode] = useState(false)
  const [speaking, setSpeaking] = useState(false)
  const [simpleLang, setSimpleLang] = useState('en')

  useEffect(() => {
    setFeedbackChoice('')
    setFeedbackCorrection('unsure')
    setFeedbackStatus('')
    setCopiedSummary(false)
    if (typeof window !== 'undefined' && window.speechSynthesis) {
      window.speechSynthesis.cancel()
    }
    setSpeaking(false)
    const detectedCode = typeof result?.detected_language === 'object' ? result.detected_language?.code : ''
    if (detectedCode?.startsWith('hi')) setSimpleLang('hi')
    else if (detectedCode?.startsWith('kn')) setSimpleLang('kn')
    else setSimpleLang('en')
  }, [result?.scan_id, originalInput, mode, result?.detected_language])

  useEffect(() => {
    return () => {
      if (typeof window !== 'undefined' && window.speechSynthesis) {
        window.speechSynthesis.cancel()
      }
    }
  }, [])

  if (!result) return null

  const isUrlMode = mode === 'url'
  const isQrMode = mode === 'qr'
  const isScam =
    result.classification === 'Scam' ||
    result.classification === 'High Risk' ||
    result.classification === 'Suspicious'
  const tone =
    isUrlMode || isQrMode
      ? result.risk_score >= 60
        ? 'danger'
        : result.risk_score >= 25
          ? 'warning'
          : 'safe'
      : result.risk_score >= 65
        ? 'danger'
        : result.risk_score >= 35
          ? 'warning'
          : 'safe'

  const keywords = result.suspicious_keywords || []
  const explanations = result.explanations || []
  const urls = result.urls_detected || []
  const warningIndicators = result.warning_indicators || []
  const actionGuide = getActionGuide(result, originalInput, mode)
  const recommendations = actionGuide.steps

  const handleCopySummary = async () => {
    try {
      await navigator.clipboard.writeText(actionGuide.complaintSummary)
      setCopiedSummary(true)
      setTimeout(() => setCopiedSummary(false), 2500)
    } catch {
      setCopiedSummary(false)
    }
  }

  const copyPack = SIMPLE_COPY[simpleLang] || SIMPLE_COPY.en
  const simpleTitle =
    tone === 'danger'
      ? copyPack.dangerTitle
      : tone === 'warning'
        ? copyPack.warningTitle
        : copyPack.safeTitle
  const simpleBullets =
    tone === 'danger'
      ? copyPack.dangerDo
      : tone === 'warning'
        ? copyPack.warningDo
        : copyPack.safeDo

  const handleReadAloud = () => {
    if (typeof window === 'undefined' || !window.speechSynthesis) return
    if (speaking) {
      window.speechSynthesis.cancel()
      setSpeaking(false)
      return
    }
    const textToSpeak = `${simpleTitle} ${simpleBullets.join(' ')}`
    const utter = new SpeechSynthesisUtterance(textToSpeak)
    utter.lang = copyPack.langTag
    utter.rate = 0.92
    utter.onend = () => setSpeaking(false)
    utter.onerror = () => setSpeaking(false)
    window.speechSynthesis.cancel()
    setSpeaking(true)
    window.speechSynthesis.speak(utter)
  }

  const category = result.primary_category || 'None detected'
  const secondaryCats = result.secondary_categories || []
  const lang = result.detected_language

  const familyShareText = `${copyPack.sharePrefix} ${result.classification} (Risk: ${result.risk_score}/100)${
    category && category !== 'None detected' ? ` • ${category}` : ''
  }.\n\n"${(originalInput || '').replace(/\b\d{6}\b/g, '[OTP]').slice(0, 180)}"`
  const whatsappShareUrl = `https://wa.me/?text=${encodeURIComponent(familyShareText)}`

  const hasMlProb = result.scam_probability !== null && result.scam_probability !== undefined
  const confidenceDisplay =
    result.confidence_score !== null && result.confidence_score !== undefined
      ? `${Number(result.confidence_score).toFixed(1)}%`
      : result.model_confidence !== null && result.model_confidence !== undefined
      ? `${(Number(result.model_confidence) * 100).toFixed(1)}%`
      : 'N/A'

  const handleFeedback = async (helpful, correctionOverride) => {
    const predictedIsScam =
      result.classification === 'Scam' ||
      result.classification === 'High Risk' ||
      result.classification === 'Suspicious'
    const correction = correctionOverride || (helpful ? (predictedIsScam ? 'scam' : 'safe') : 'unsure')
    const payload = {
      scan_id: result.scan_id || null,
      scan_type: mode,
      predicted_classification: result.classification,
      user_correction: correction,
      helpful,
      risk_score: result.risk_score,
      primary_category: category,
      detected_language: typeof lang === 'object' ? lang?.code : lang || null,
    }

    setFeedbackChoice(helpful ? 'yes' : 'no')
    setFeedbackStatus('Saving feedback…')

    try {
      const response = await submitFeedback(payload)
      if (response?.saved_to_db) {
        setFeedbackStatus('Thank you. Your feedback was recorded.')
      } else {
        const savedLocally = saveFeedbackLocally(payload)
        setFeedbackStatus(
          savedLocally
            ? 'Thank you. Feedback is saved locally on this device.'
            : 'Feedback could not be saved because browser storage is unavailable.'
        )
      }
    } catch (error) {
      const backendUnavailable =
        error.message?.startsWith('Cannot reach ScamShield backend') ||
        error.message?.startsWith('Request timed out')
      if (!backendUnavailable) {
        setFeedbackStatus(error.message || 'Feedback could not be submitted.')
        return
      }

      const savedLocally = saveFeedbackLocally(payload)
      setFeedbackStatus(
        savedLocally
          ? 'Backend unavailable. Feedback is saved locally on this device.'
          : 'Feedback could not be saved because the backend and browser storage are unavailable.'
      )
    }
  }

  return (
    <section className="results-dashboard animate-slide-up" aria-label="Analysis results">
      {/* Simple Mode / Family Safety Bar */}
      <div className="simple-mode-bar card">
        <div className="simple-mode-left">
          <Eye size={16} className="text-purple" />
          <span>View mode:</span>
          <div className="simple-toggle-group" role="group" aria-label="Result view mode">
            <button
              type="button"
              className={`simple-toggle-btn ${!simpleMode ? 'active' : ''}`}
              onClick={() => setSimpleMode(false)}
            >
              Detailed
            </button>
            <button
              type="button"
              className={`simple-toggle-btn ${simpleMode ? 'active' : ''}`}
              onClick={() => setSimpleMode(true)}
            >
              Simple (Elderly-Friendly)
            </button>
          </div>
        </div>
        <div className="simple-mode-right">
          <select
            aria-label="Simple mode language"
            className="source-select"
            value={simpleLang}
            onChange={(e) => setSimpleLang(e.target.value)}
          >
            <option value="en">English</option>
            <option value="hi">हिन्दी</option>
            <option value="kn">ಕನ್ನಡ</option>
          </select>
          <button type="button" className="btn btn-secondary simple-action-btn" onClick={handleReadAloud}>
            {speaking ? <Square size={15} /> : <Volume2 size={15} />}
            <span>{speaking ? 'Stop' : 'Read Aloud'}</span>
          </button>
          <a
            href={whatsappShareUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-secondary simple-action-btn whatsapp-btn"
          >
            <MessageCircle size={15} />
            <span>Ask Family</span>
          </a>
        </div>
      </div>

      {simpleMode ? (
        <div className={`card simple-verdict-card verdict-${tone}`}>
          <div className={`verdict-icon-wrap icon-${tone} simple-icon-lg`}>
            {tone === 'danger' ? (
              <ShieldAlert size={42} />
            ) : tone === 'warning' ? (
              <AlertTriangle size={42} />
            ) : (
              <ShieldCheck size={42} />
            )}
          </div>
          <h2 className="simple-verdict-title">{simpleTitle}</h2>
          <ul className="simple-bullets">
            {simpleBullets.map((b, idx) => (
              <li key={idx}>{b}</li>
            ))}
          </ul>
          <div className="simple-big-actions">
            <button type="button" className="btn btn-primary" onClick={handleReadAloud}>
              {speaking ? <Square size={18} /> : <Volume2 size={18} />}
              <span>{speaking ? 'Stop Reading' : 'Read This Aloud'}</span>
            </button>
            <a
              href={whatsappShareUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-secondary whatsapp-btn"
            >
              <MessageCircle size={18} />
              <span>Ask Family on WhatsApp</span>
            </a>
            {tone !== 'safe' && (
              <a href="tel:1930" className="btn btn-secondary simple-helpline-btn">
                <PhoneCall size={18} />
                <span>Call 1930 (Free Helpline)</span>
              </a>
            )}
          </div>
        </div>
      ) : (
      <>
      {/* Top verdict banner */}
      <div className={`verdict-banner verdict-${tone} card`}>
        <div className="verdict-left">
          <div className={`verdict-icon-wrap icon-${tone}`}>
            {tone === 'danger' ? (
              <ShieldAlert size={28} />
            ) : tone === 'warning' ? (
              <AlertTriangle size={28} />
            ) : (
              <ShieldCheck size={28} />
            )}
          </div>
          <div>
            <p className="eyebrow">Classification Verdict</p>
            <h2 className="verdict-title">
              {result.classification}
              {!isUrlMode && result.classification === 'Safe' && (
                <span className="verdict-qualifier"> (Not a guarantee)</span>
              )}
            </h2>

            {/* Category & Language badges */}
            {!isUrlMode && (
              <div className="meta-badge-row">
                <span className={`meta-badge ${category !== 'None detected' ? 'badge-danger' : 'badge-neutral'}`}>
                  <Layers size={13} />
                  <span>Category: {category}</span>
                </span>
                {secondaryCats.map((sc) => (
                  <span key={sc} className="meta-badge badge-purple">
                    + {sc}
                  </span>
                ))}
                {lang && (
                  <span className={`meta-badge ${lang.supported ? 'badge-blue' : 'badge-warning'}`}>
                    <Globe size={13} />
                    <span>{lang.label}</span>
                  </span>
                )}
              </div>
            )}

            <p className="verdict-subtitle">{result.safety_disclaimer}</p>
          </div>
        </div>
        <RiskGauge score={result.risk_score} riskLevel={result.risk_level} />
      </div>

      {/* Metrics row: clearly separate Risk Score vs Confidence Score */}
      {!isUrlMode && (
        <div className="metrics-grid">
          <div className="metric-card card">
            <span className="metric-label">Risk Score</span>
            <span className={`metric-value text-${tone}`}>{result.risk_score} / 100</span>
            <div className="mini-bar">
              <div
                className={`mini-bar-fill fill-${tone}`}
                style={{ width: `${Math.min(100, Number(result.risk_score ?? 0))}%` }}
              />
            </div>
            <span className="metric-hint">Combined threat severity (ML + category + URL rules)</span>
          </div>

          <div className="metric-card card">
            <span className="metric-label">Confidence Score</span>
            <span className="metric-value text-blue">{confidenceDisplay}</span>
            <div className="mini-bar">
              <div
                className="mini-bar-fill fill-blue"
                style={{
                  width: `${
                    confidenceDisplay === 'N/A'
                      ? 0
                      : Math.min(100, parseFloat(confidenceDisplay))
                  }%`,
                }}
              />
            </div>
            <span className="metric-hint">
              {hasMlProb
                ? `Model confidence in "${result.classification}"`
                : 'Rule evidence confidence (non-English lexicon)'}
            </span>
          </div>

          {hasMlProb && (
            <div className="metric-card card">
              <span className="metric-label">Scam Probability (ML)</span>
              <span className={`metric-value text-${tone}`}>
                {(Number(result.scam_probability) * 100).toFixed(1)}%
              </span>
              <div className="mini-bar">
                <div
                  className={`mini-bar-fill fill-${tone}`}
                  style={{ width: `${Math.min(100, Number(result.scam_probability) * 100)}%` }}
                />
              </div>
              <span className="metric-hint">English TF-IDF + SVM scam class probability</span>
            </div>
          )}

          <div className="metric-card card">
            <span className="metric-label">Analysis Engine</span>
            <span className="metric-value metric-model">
              <Cpu size={18} />
              <span>{result.model_name || 'ScamShield Engine'}</span>
            </span>
            <span className="metric-hint">{result.language_support_note || 'Offline analysis'}</span>
          </div>
        </div>
      )}

      {/* ML 8-Category Probability Distribution */}
      {!isUrlMode && result.category_probabilities && Object.keys(result.category_probabilities).length > 0 && (
        <div className="card panel-card">
          <div className="panel-header">
            <Cpu size={18} className="text-purple" />
            <h3>ML 8-Category Probability Breakdown</h3>
          </div>
          <div className="cat-prob-list">
            {Object.entries(result.category_probabilities).map(([catName, prob]) => {
              const pct = (Number(prob) * 100).toFixed(1)
              const isTop = catName === category
              return (
                <div key={catName} className="cat-prob-row">
                  <span className={`cat-prob-name ${isTop ? 'text-danger' : ''}`}>
                    {isTop ? `● ${catName}` : catName}
                  </span>
                  <div className="mini-bar" style={{ flex: 1 }}>
                    <div
                      className={`mini-bar-fill ${isTop ? 'fill-danger' : 'fill-blue'}`}
                      style={{ width: `${Math.max(1, Number(prob) * 100)}%`, opacity: isTop ? 1 : 0.65 }}
                    />
                  </div>
                  <span className="cat-prob-pct mono-text">{pct}%</span>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Structured Warning Indicators */}
      {!isUrlMode && result.reality_checks?.length > 0 && (
        <div className="reality-checks-stack">
          {result.reality_checks.map((rc) => (
            <div key={rc.code} className="card panel-card reality-check-card">
              <div className="action-guide-header">
                <div className="panel-header">
                  <ShieldAlert size={19} className="text-danger" />
                  <h3>{rc.title}</h3>
                </div>
                <span className="risk-level-pill pill-danger">
                  {(rc.severity || 'HIGH').toUpperCase()}
                </span>
              </div>
              <p className="reality-check-msg">{rc.message}</p>
              {rc.recovery_steps?.length > 0 && (
                <ul className="explanation-list">
                  {rc.recovery_steps.map((step, idx) => (
                    <li key={idx} className="explanation-item">
                      <span className="bullet-dot" />
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}

      {!isUrlMode && (result.extracted_phones?.length > 0 || result.official_helplines?.length > 0) && (
        <div className="card panel-card">
          <div className="panel-header">
            <PhoneCall size={18} className="text-blue" />
            <h3>Phone Number Check &amp; Official Helplines</h3>
          </div>
          {result.extracted_phones?.length > 0 && (
            <div className="phone-check-list">
              {result.extracted_phones.map((p) => (
                <div
                  key={p.number}
                  className={`phone-check-item ${p.suspicious ? 'border-danger' : 'border-warning'}`}
                >
                  <div className="url-mini-top">
                    <span className="mono-text">{p.masked}</span>
                    <span className={`risk-level-pill ${p.suspicious ? 'pill-danger' : 'pill-warning'}`}>
                      {p.suspicious ? 'LIKELY FAKE HELPLINE' : 'VERIFY BEFORE CALLING'}
                    </span>
                  </div>
                  {p.reason && <p className="indicator-detail">{p.reason}</p>}
                </div>
              ))}
            </div>
          )}
          {result.official_helplines?.length > 0 && (
            <div className="helpline-grid">
              {result.official_helplines.map((h) => (
                <div key={h.org} className="helpline-card">
                  <strong>{h.org}</strong>
                  <span className="mono-text helpline-phone">{h.phone}</span>
                  <p className="indicator-detail">{h.note}</p>
                  {h.website && (
                    <a
                      href={h.website}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="helpline-link"
                    >
                      Official portal <ExternalLink size={12} />
                    </a>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {warningIndicators.length > 0 && (
        <div className="card panel-card">
          <div className="panel-header">
            <AlertTriangle size={18} className="text-warning" />
            <h3>Warning Indicators ({warningIndicators.length})</h3>
          </div>
          <div className="indicator-grid">
            {warningIndicators.map((ind, idx) => {
              const sev = ind.severity === 'high' ? 'danger' : ind.severity === 'medium' ? 'warning' : 'safe'
              return (
                <div key={`${ind.code}-${idx}`} className={`indicator-card border-${sev}`}>
                  <div className="indicator-top">
                    <span className="indicator-label">{ind.label}</span>
                    <span className={`risk-level-pill pill-${sev}`}>
                      {ind.severity.toUpperCase()}
                    </span>
                  </div>
                  <p className="indicator-detail">{ind.detail}</p>
                  {isUrlMode && ind.risk_points > 0 && (
                    <p className="indicator-detail">Risk score contribution: +{ind.risk_points}</p>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Highlighted Message & Explanations */}
      <div className="results-two-col">
        {isQrMode ? (
          <div className="card panel-card">
            <div className="panel-header">
              <QrCode size={18} className="text-purple" />
              <h3>Decoded QR Payload (Offline)</h3>
            </div>
            <div className="message-preview-box mono-text" style={{ wordBreak: 'break-all' }}>
              {originalInput}
            </div>
            {result.upi_details && (
              <div className="upi-details-grid">
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Action</span>
                  <span className="upi-detail-value mono-text">{result.upi_details.action.toUpperCase()}</span>
                </div>
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Payee UPI ID</span>
                  <span className="upi-detail-value mono-text">{result.upi_details.pa}</span>
                </div>
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Payee Name</span>
                  <span className="upi-detail-value">{result.upi_details.pn}</span>
                </div>
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Pre-filled Amount</span>
                  <span className="upi-detail-value">{result.upi_details.am}</span>
                </div>
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Note (tn)</span>
                  <span className="upi-detail-value">{result.upi_details.tn}</span>
                </div>
                <div className="upi-detail-item">
                  <span className="upi-detail-label">Merchant Code</span>
                  <span className="upi-detail-value">{result.upi_details.mc}</span>
                </div>
              </div>
            )}
          </div>
        ) : !isUrlMode ? (
          <div className="card panel-card">
            <div className="panel-header">
              <Tag size={18} className="text-purple" />
              <h3>Message Inspection &amp; Keyword Highlights</h3>
            </div>
            <div className="message-preview-box">
              <HighlightedMessage text={originalInput} keywords={keywords} />
            </div>
            {keywords.length > 0 ? (
              <div className="chip-group">
                {keywords.map((kw) => (
                  <span key={kw} className="kw-chip">
                    {kw}
                  </span>
                ))}
              </div>
            ) : (
              <p className="muted-note">
                <Info size={14} /> No suspicious keywords flagged in this message.
              </p>
            )}
          </div>
        ) : (
          <div className="card panel-card">
            <div className="panel-header">
              <Link2 size={18} className="text-purple" />
              <h3>Offline URL Lexical Report</h3>
            </div>
            <div className="message-preview-box mono-text">{originalInput}</div>
            <p className="muted-note">
              Hostname: <strong>{result.hostname || result.domain}</strong>
              {' • '}Registered domain: <strong>{result.registered_domain || 'N/A'}</strong>
              {' • '}Public suffix: <strong>{result.public_suffix || 'N/A'}</strong>
              {' • '}Subdomain: <strong>{result.subdomain || 'None'}</strong>
              {' • '}Scheme: <strong>{result.scheme || 'Not specified'}</strong>
              {' • '}Analyzed offline (never visited)
            </p>
            {result.indicators?.length > 0 ? (
              <div className="chip-group" style={{ marginTop: '0.65rem' }}>
                {result.indicators.map((ind) => (
                  <span key={ind} className="kw-chip">
                    {ind.replace(/_/g, ' ')}
                  </span>
                ))}
              </div>
            ) : (
              <p className="muted-note" style={{ marginTop: '0.5rem' }}>
                No lexical red-flag indicators triggered.
              </p>
            )}
          </div>
        )}

        <div className="card panel-card">
          <div className="panel-header">
            <Lightbulb size={18} className="text-blue" />
            <h3>Why Was This Flagged?</h3>
          </div>
          <ul className="explanation-list">
            {explanations.map((item, idx) => (
              <li key={idx} className="explanation-item">
                <span className="bullet-dot" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Embedded URLs detected inside message */}
      {!isUrlMode && urls.length > 0 && (
        <div className="card panel-card">
          <div className="panel-header">
            <Link2 size={18} className="text-danger" />
            <h3>Detected URLs ({urls.length}) — Inspected Offline</h3>
          </div>
          <div className="url-cards-grid">
            {urls.map((u, idx) => {
              const uTone = u.risk_score >= 60 ? 'danger' : u.risk_score >= 25 ? 'warning' : 'safe'
              return (
                <div key={idx} className={`url-mini-card border-${uTone}`}>
                  <div className="url-mini-top">
                    <span className="mono-text url-domain">{u.domain}</span>
                    <span className={`risk-level-pill pill-${uTone}`}>
                      {u.classification} ({u.risk_score})
                    </span>
                  </div>
                  <ul className="url-mini-reasons">
                    {u.explanations.map((e, i) => (
                      <li key={i}>{e}</li>
                    ))}
                  </ul>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* One-Click Report & Next Steps Action Card */}
      <div className={`card panel-card recommendations-card action-guide-card urgency-${actionGuide.urgency}`}>
        <div className="action-guide-header">
          <div className="panel-header">
            <CheckCircle2 size={18} className={isScam ? 'text-danger' : 'text-safe'} />
            <h3>{actionGuide.title}</h3>
          </div>
          <span
            className={`risk-level-pill pill-${
              actionGuide.urgency === 'critical' || actionGuide.urgency === 'high'
                ? 'danger'
                : actionGuide.urgency === 'medium'
                  ? 'warning'
                  : 'safe'
            }`}
          >
            {actionGuide.urgency.toUpperCase()} PRIORITY
          </span>
        </div>
        <p className="muted-note">{actionGuide.subtitle}</p>

        {actionGuide.actions.length > 0 && (
          <div className="action-links-grid">
            {actionGuide.actions.map((action) => (
              <a
                key={action.label}
                href={action.href}
                target={action.kind === 'link' ? '_blank' : undefined}
                rel={action.kind === 'link' ? 'noopener noreferrer' : undefined}
                className={`action-link-card ${action.kind === 'tel' ? 'action-tel' : ''}`}
              >
                <div className="action-link-top">
                  {action.kind === 'tel' ? <PhoneCall size={16} /> : <ExternalLink size={16} />}
                  <strong>{action.label}</strong>
                </div>
                <span>{action.detail}</span>
              </a>
            ))}
          </div>
        )}

        <div className="rec-grid">
          {recommendations.map((tip, idx) => (
            <div key={idx} className="rec-item">
              <span className="rec-num">{idx + 1}</span>
              <p>{tip}</p>
            </div>
          ))}
        </div>

        <div className="report-actions-row">
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleCopySummary}
          >
            {copiedSummary ? <Check size={16} /> : <Copy size={16} />}
            <span>{copiedSummary ? 'Complaint Summary Copied!' : 'Copy Complaint Summary'}</span>
          </button>
          <button
            type="button"
            className="btn btn-secondary report-download-btn"
            onClick={() => downloadAnalysisReport(result, originalInput, mode)}
          >
            <Download size={16} />
            <span>Download PDF report</span>
          </button>
        </div>
      </div>

      <div className="card panel-card feedback-card">
        <div className="panel-header">
          <Lightbulb size={18} className="text-purple" />
          <h3>Was this result helpful?</h3>
        </div>

        {feedbackStatus ? (
          <p className="feedback-status" role="status">{feedbackStatus}</p>
        ) : (
          <>
            {feedbackChoice !== 'no' ? (
              <div className="feedback-actions">
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => handleFeedback(true)}
                >
                  Yes, it was useful
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => setFeedbackChoice('no')}
                >
                  No, it was incorrect
                </button>
              </div>
            ) : (
              <div className="feedback-form">
                <span className="feedback-label">What should the result be?</span>
                <div className="feedback-actions">
                  {[
                    ['scam', 'Scam'],
                    ['safe', 'Safe'],
                    ['unsure', 'Unsure'],
                  ].map(([value, label]) => (
                    <button
                      key={value}
                      type="button"
                      className={`btn btn-secondary ${feedbackCorrection === value ? 'feedback-selected' : ''}`}
                      onClick={() => setFeedbackCorrection(value)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => handleFeedback(false, feedbackCorrection)}
                >
                  Submit correction
                </button>
              </div>
            )}
          </>
        )}
      </div>
      </>
      )}
    </section>
  )
}
