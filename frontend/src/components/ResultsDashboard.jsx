import React from 'react'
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
} from 'lucide-react'
import { RiskGauge } from './RiskGauge'
import { HighlightedMessage } from './HighlightedMessage'

const SCAM_RECOMMENDATIONS = [
  'Do not click any links, download attachments, or call phone numbers inside the message.',
  'Never share OTPs, UPI PINs, CVVs, passwords, or bank details—even if the sender claims to be your bank.',
  'Independently verify by visiting the official website or calling the number on the back of your card.',
  'Block the sender and report the message to your carrier or cybercrime portal (e.g., 1930 / cybercrime.gov.in).',
]

const SAFE_RECOMMENDATIONS = [
  'Even when the model predicts Safe, stay cautious with unexpected links, attachments, or urgent requests.',
  'Confirm unusual financial, prize, or login requests directly through a trusted channel.',
  'Never share one-time passcodes (OTPs) or UPI PINs with anyone.',
]

export function ResultsDashboard({ result, originalInput, mode = 'message' }) {
  if (!result) return null

  const isUrlMode = mode === 'url'
  const isScam =
    result.classification === 'Scam' ||
    result.classification === 'High Risk' ||
    result.classification === 'Suspicious'
  const tone = isUrlMode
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
  const recommendations = isScam ? SCAM_RECOMMENDATIONS : SAFE_RECOMMENDATIONS

  const hasMlProb = result.scam_probability !== null && result.scam_probability !== undefined
  const confidenceDisplay =
    result.confidence_score !== null && result.confidence_score !== undefined
      ? `${Number(result.confidence_score).toFixed(1)}%`
      : result.model_confidence !== null && result.model_confidence !== undefined
      ? `${(Number(result.model_confidence) * 100).toFixed(1)}%`
      : 'N/A'

  const category = result.primary_category || 'None detected'
  const secondaryCats = result.secondary_categories || []
  const lang = result.detected_language

  return (
    <section className="results-dashboard animate-slide-up" aria-label="Analysis results">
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
        {!isUrlMode ? (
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

      {/* Safety Recommendations */}
      <div className="card panel-card recommendations-card">
        <div className="panel-header">
          <CheckCircle2 size={18} className={isScam ? 'text-danger' : 'text-safe'} />
          <h3>Safety Recommendations</h3>
        </div>
        <div className="rec-grid">
          {recommendations.map((tip, idx) => (
            <div key={idx} className="rec-item">
              <span className="rec-num">{idx + 1}</span>
              <p>{tip}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  )
}
