import { Shield3D } from '../components/Shield3D'
import React from 'react'
import {
  ShieldCheck,
  ScanSearch,
  Link2,
  Cpu,
  Lock,
  ArrowRight,
  AlertTriangle,
  Zap,
  CircleCheck,
  Gauge,
} from 'lucide-react'
import { HistoryPanel } from '../components/HistoryPanel'

const FEATURES = [
  {
    icon: Cpu,
    title: 'TF-IDF + Calibrated ML',
    description:
      'Powered by a Scikit-learn Linear SVM pipeline trained on deduplicated SMS spam data with zero leakage.',
    accent: 'purple',
  },
  {
    icon: Link2,
    title: 'Offline Lexical URL Analysis',
    description:
      'Detects shortened links, IP hosts, suspicious TLDs, and brand impersonation without ever visiting the URL.',
    accent: 'blue',
  },
  {
    icon: AlertTriangle,
    title: 'Explainable Risk Signals',
    description:
      'Highlights suspicious keywords, separates scam probability from model confidence, and explains each verdict.',
    accent: 'danger',
  },
  {
    icon: Lock,
    title: 'Privacy-First Design',
    description:
      'Backend never logs raw user messages or query strings. Local scan history automatically masks long numeric codes.',
    accent: 'safe',
  },
]

export function HomePage({ onNavigate, history, onSelectHistory }) {
  return (
    <div className="page animate-fade-in">
      {/* Hero */}
      <section className="hero">
        <Shield3D />
        <div className="hero-badge">
          <Zap size={14} />
          <span>Real-Time NLP &amp; Lexical Threat Detection</span>
        </div>
        <h1 className="hero-title reveal-item">
          Detect Scam Messages Before They <span className="gradient-text">Strike</span>
        </h1>
        <p className="hero-subtitle reveal-item">
          <strong>ScamShield AI</strong> analyzes SMS, WhatsApp messages, phishing texts, OTP
          scams, fake prize alerts, job scams, and suspicious URLs directly through our FastAPI
          machine learning backend.
        </p>
        <div className="hero-actions reveal-item">
          <button
            type="button"
            className="btn btn-primary btn-lg"
            onClick={() => onNavigate('analyze')}
          >
            <ScanSearch size={18} />
            <span>Analyze a Message</span>
            <ArrowRight size={16} />
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-lg"
            onClick={() => onNavigate('about')}
          >
            <ShieldCheck size={18} />
            <span>How It Works</span>
          </button>
        </div>
        <div className="hero-proof reveal-item" aria-label="ScamShield capabilities">
          <span><CircleCheck size={15} /> Explainable verdicts</span>
          <span><Lock size={15} /> Privacy-first checks</span>
          <span><Gauge size={15} /> Instant local analysis</span>
        </div>
      </section>

      {/* Feature cards */}
      <section className="features-grid" aria-label="Core capabilities">
        {FEATURES.map(({ icon: Icon, title, description, accent }, index) => (
          <div
            key={title}
            className="card feature-card reveal-card"
            style={{ '--card-delay': `${index * 90}ms` }}
          >
            <div className={`feature-icon icon-${accent}`}>
              <Icon size={22} />
            </div>
            <h3>{title}</h3>
            <p>{description}</p>
          </div>
        ))}
      </section>

      {/* Recent history preview */}
      <div className="home-history-wrap">
        <HistoryPanel
          items={history}
          compact
          onSelect={(entry) => {
            onSelectHistory(entry)
            onNavigate('analyze')
          }}
        />
      </div>
    </div>
  )
}
