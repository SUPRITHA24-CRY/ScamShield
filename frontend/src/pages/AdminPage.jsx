import React, { useEffect, useState } from 'react'
import {
  BarChart3,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Database,
  Globe,
  Layers,
} from 'lucide-react'
import { fetchFeedbackStats, fetchStats } from '../api/client'
import { loadFeedbackHistory } from '../utils/history'

function StatCard({ icon: Icon, label, value, tone = 'blue' }) {
  return (
    <div className="card admin-stat-card">
      <span className={`admin-stat-icon icon-${tone}`}>
        <Icon size={20} />
      </span>
      <div>
        <span className="admin-stat-label">{label}</span>
        <strong className={`admin-stat-value text-${tone}`}>{value}</strong>
      </div>
    </div>
  )
}

function DistributionList({ title, icon: Icon, items, emptyText }) {
  const entries = Object.entries(items || {}).sort((a, b) => Number(b[1]) - Number(a[1]))
  const max = entries.length ? Math.max(...entries.map(([, value]) => Number(value))) : 0

  return (
    <div className="card panel-card admin-distribution">
      <div className="panel-header">
        <Icon size={18} className="text-purple" />
        <h3>{title}</h3>
      </div>
      {entries.length ? (
        <div className="admin-bars">
          {entries.map(([label, value]) => (
            <div className="admin-bar-row" key={label}>
              <div className="admin-bar-label">
                <span>{label.replace(/_/g, ' ')}</span>
                <strong>{value}</strong>
              </div>
              <div className="admin-bar-track">
                <div
                  className="admin-bar-fill"
                  style={{ width: `${max ? (Number(value) / max) * 100 : 0}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="muted-note">{emptyText}</p>
      )}
    </div>
  )
}

export function AdminPage({ history = [] }) {
  const [stats, setStats] = useState(null)
  const [feedbackStats, setFeedbackStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadStats = async () => {
    setLoading(true)
    setError('')
    try {
      const [scanData, feedbackData] = await Promise.all([
        fetchStats(),
        fetchFeedbackStats(),
      ])
      setStats(scanData)
      setFeedbackStats(feedbackData)
    } catch (err) {
      setError(err.message || 'Could not load analytics.')
      setStats(null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadStats()
  }, [])

  const total = Number(stats?.total_scans || 0)
  const scam = Number(stats?.scam_count || 0)
  const suspicious = Number(stats?.suspicious_count || 0)
  const safe = Number(stats?.safe_count || 0)
  const localFeedback = loadFeedbackHistory()
  const feedbackTotal = feedbackStats?.db_available
    ? feedbackStats.total_feedback
    : localFeedback.length
  const feedbackHelpful = feedbackStats?.db_available
    ? feedbackStats.helpful_count
    : localFeedback.filter((item) => item.helpful).length
  const feedbackCorrections = feedbackStats?.db_available
    ? feedbackStats.correction_count
    : localFeedback.filter((item) => !item.helpful).length

  return (
    <div className="page animate-fade-in">
      <div className="page-heading admin-heading">
        <div>
          <h1>Analytics Dashboard</h1>
          <p>Detection totals, verdicts, categories, and language coverage.</p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadStats} disabled={loading}>
          <RefreshCw size={16} />
          <span>{loading ? 'Refreshing…' : 'Refresh'}</span>
        </button>
      </div>

      {error && <div className="error-banner" role="alert">{error}</div>}

      {stats?.db_available === false && (
        <div className="card admin-db-note">
          <Database size={18} />
          <span>{stats.note || 'MongoDB is unavailable. Showing browser-local history only.'}</span>
        </div>
      )}

      <div className="admin-stats-grid">
        <StatCard icon={BarChart3} label="Total scans" value={total || history.length} tone="blue" />
        <StatCard icon={ShieldAlert} label="Scam / high risk" value={scam} tone="danger" />
        <StatCard icon={AlertTriangle} label="Suspicious" value={suspicious} tone="warning" />
        <StatCard icon={ShieldCheck} label="Safe" value={safe} tone="safe" />
      </div>

      <div className="card panel-card feedback-analytics">
        <div className="panel-header">
          <ShieldCheck size={18} className="text-purple" />
          <h3>Feedback Quality</h3>
        </div>
        <div className="feedback-analytics-grid">
          <div>
            <span className="metric-label">Total responses</span>
            <strong>{feedbackTotal}</strong>
          </div>
          <div>
            <span className="metric-label">Helpful results</span>
            <strong>{feedbackHelpful}</strong>
          </div>
          <div>
            <span className="metric-label">User corrections</span>
            <strong>{feedbackCorrections}</strong>
          </div>
          <div>
            <span className="metric-label">Corrected to Scam / Safe</span>
            <strong>
              {feedbackStats?.db_available
                ? `${feedbackStats.corrected_to_scam} / ${feedbackStats.corrected_to_safe}`
                : `${localFeedback.filter((item) => !item.helpful && item.user_correction === 'scam').length} / ${localFeedback.filter((item) => !item.helpful && item.user_correction === 'safe').length}`}
            </strong>
          </div>
        </div>
        <p className="muted-note">
          {feedbackStats?.db_available
            ? 'Only aggregate counts are shown; feedback comments and message content are not displayed.'
            : 'MongoDB is unavailable. Counts include feedback saved in this browser only.'}
        </p>
      </div>

      <div className="admin-distributions">
        <DistributionList
          title="Scam Categories"
          icon={Layers}
          items={stats?.by_category}
          emptyText="No category distribution is available yet."
        />
        <DistributionList
          title="Detected Languages"
          icon={Globe}
          items={stats?.by_language}
          emptyText="No language distribution is available yet."
        />
      </div>

      <div className="card panel-card">
        <div className="panel-header">
          <Database size={18} className="text-blue" />
          <h3>Recent Local Activity</h3>
        </div>
        {history.length ? (
          <div className="table-wrap">
            <table className="benchmark-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Verdict</th>
                  <th>Risk</th>
                  <th>Category</th>
                </tr>
              </thead>
              <tbody>
                {history.slice(0, 10).map((item) => (
                  <tr key={item.id}>
                    <td>{item.type || 'message'}</td>
                    <td>{item.classification}</td>
                    <td>{item.risk_score}/100</td>
                    <td>{item.primary_category || 'N/A'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="muted-note">No recent scans are stored on this device.</p>
        )}
      </div>
    </div>
  )
}
