import React from 'react'
import { Shield, Cpu, Database, Lock, AlertTriangle, Code2 } from 'lucide-react'

const MODEL_METRICS = [
  { name: 'Logistic Regression', cvF1: '0.9465', acc: '99.22%', prec: '97.62%', rec: '96.09%', f1: '0.9685' },
  { name: 'Multinomial Naive Bayes', cvF1: '0.9457', acc: '98.74%', prec: '99.15%', rec: '90.62%', f1: '0.9469' },
  { name: 'Linear SVM (Calibrated)*', cvF1: '0.9509', acc: '99.22%', prec: '98.39%', rec: '95.31%', f1: '0.9683' },
]

export function AboutPage() {
  return (
    <div className="page animate-fade-in">
      <div className="page-heading">
        <h1>About ScamShield AI</h1>
        <p>
          An end-to-end intelligent scam detection system combining NLP, Scikit-learn text
          classification, offline lexical URL analysis, and privacy-first FastAPI design.
        </p>
      </div>

      <div className="about-grid">
        <div className="card panel-card">
          <div className="panel-header">
            <Cpu size={18} className="text-purple" />
            <h3>Machine Learning Pipeline</h3>
          </div>
          <p className="about-text">
            Trained on the <strong>UCI SMS Spam Collection</strong> (5,574 raw rows; 414 exact
            duplicates removed before splitting to prevent data leakage; 5,158 usable rows).
            Volatile entities like URLs, phone numbers, currency amounts, and long codes are
            normalized into tokens before <code>TfidfVectorizer</code> runs strictly inside the
            Scikit-learn pipeline.
          </p>
        </div>

        <div className="card panel-card">
          <div className="panel-header">
            <Code2 size={18} className="text-blue" />
            <h3>Full-Stack Architecture</h3>
          </div>
          <p className="about-text">
            The <strong>React + Vite</strong> dashboard communicates with a{' '}
            <strong>Python FastAPI</strong> backend via <code>POST /analyze</code>,{' '}
            <code>POST /analyze-url</code>, and <code>GET /health</code>. Zero prediction results
            are hardcoded—every score comes directly from the saved <code>joblib</code> model.
          </p>
        </div>

        <div className="card panel-card">
          <div className="panel-header">
            <Lock size={18} className="text-safe" />
            <h3>Security &amp; Privacy</h3>
          </div>
          <p className="about-text">
            The backend never logs raw user messages or full URL query strings—only short SHA-256
            hashes, lengths, and latency metrics. Suspicious URLs are analyzed strictly offline as
            strings and are never opened, fetched, or DNS-resolved.
          </p>
        </div>

        <div className="card panel-card">
          <div className="panel-header">
            <AlertTriangle size={18} className="text-danger" />
            <h3>Limitations &amp; Responsible Use</h3>
          </div>
          <p className="about-text">
            No ML classifier is 100% accurate. A <strong>Safe</strong> prediction only means the
            message did not strongly resemble known scams in the training dataset—it is never a
            guarantee of safety. Always verify unexpected links, OTPs, and payment requests.
          </p>
        </div>
      </div>

      {/* Real Model Benchmark Table */}
      <div className="card panel-card">
        <div className="panel-header">
          <Database size={18} className="text-purple" />
          <h3>Verified Model Benchmark (Stratified 80/20 Hold-Out Test Set)</h3>
        </div>
        <div className="table-wrap">
          <table className="metrics-table">
            <thead>
              <tr>
                <th>Model</th>
                <th>5-Fold CV F1</th>
                <th>Accuracy</th>
                <th>Precision</th>
                <th>Recall</th>
                <th>F1-Score</th>
              </tr>
            </thead>
            <tbody>
              {MODEL_METRICS.map((row) => (
                <tr key={row.name} className={row.name.includes('*') ? 'selected-row' : ''}>
                  <td>
                    <span className="model-cell">
                      {row.name.includes('*') && <Shield size={14} className="text-purple" />}
                      {row.name}
                    </span>
                  </td>
                  <td>{row.cvF1}</td>
                  <td>{row.acc}</td>
                  <td>{row.prec}</td>
                  <td>{row.rec}</td>
                  <td><strong>{row.f1}</strong></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted-note" style={{ marginTop: '0.75rem' }}>
          *Selected model based on highest 5-fold Stratified Cross-Validation F1-score on the
          training set (0.9509 ± 0.0131) to prevent test-set selection leakage.
        </p>
      </div>
    </div>
  )
}
