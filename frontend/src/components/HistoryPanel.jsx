import React from 'react'
import { History, Trash2, Link2, MessageSquareWarning, ArrowRight, Database, X } from 'lucide-react'

export function HistoryPanel({ items = [], onClear, onDelete, onSelect, compact = false, dbConnected = false }) {
  const displayed = compact ? items.slice(0, 5) : items

  return (
    <section className="history-panel card">
      <div className="panel-header spread">
        <div className="panel-header-left">
          <History size={18} className="text-purple" />
          <h3>{compact ? 'Recent Scans' : `Scan History (${items.length})`}</h3>
          <span
            className={`risk-level-pill ${dbConnected ? 'pill-safe' : 'pill-warning'}`}
            style={{ marginLeft: '0.35rem', fontSize: '0.68rem' }}
            title={
              dbConnected
                ? 'Synced with MongoDB'
                : 'MongoDB unavailable — stored locally in browser'
            }
          >
            <Database size={10} style={{ display: 'inline', marginRight: '3px' }} />
            {dbConnected ? 'MongoDB' : 'Local'}
          </span>
        </div>
        {items.length > 0 && onClear && (
          <button type="button" className="btn btn-ghost-danger btn-sm" onClick={onClear}>
            <Trash2 size={14} />
            <span>Clear All</span>
          </button>
        )}
      </div>

      {displayed.length === 0 ? (
        <div className="empty-state">
          <History size={28} className="empty-icon" />
          <p>No scans yet. Analyze a message or URL to populate your history.</p>
          <span className="muted-note">
            Long digit sequences (like OTPs) are automatically redacted before storage.
          </span>
        </div>
      ) : (
        <div className="history-list">
          {displayed.map((entry) => {
            const tone =
              entry.risk_score >= 65 ? 'danger' : entry.risk_score >= 35 ? 'warning' : 'safe'
            const dateStr = new Date(entry.timestamp || entry.created_at).toLocaleString([], {
              month: 'short',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit',
            })
            return (
              <div key={entry.id} className="history-item" style={{ paddingRight: '0.7rem' }}>
                <button
                  type="button"
                  onClick={() => onSelect && onSelect(entry)}
                  style={{
                    all: 'unset',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: '1rem',
                    flex: 1,
                    minWidth: 0,
                    cursor: 'pointer',
                  }}
                >
                  <div className="history-item-main">
                    <div className="history-item-meta">
                      <span className="history-type">
                        {entry.type === 'url' ? (
                          <Link2 size={13} />
                        ) : (
                          <MessageSquareWarning size={13} />
                        )}
                        {entry.type === 'url' ? 'URL' : (entry.source || 'SMS').toUpperCase()}
                      </span>
                      {entry.primary_category && entry.primary_category !== 'None detected' && (
                        <span className="history-date">• {entry.primary_category}</span>
                      )}
                      <span className="history-date">{dateStr}</span>
                    </div>
                    <p className="history-preview">{entry.preview}</p>
                  </div>
                  <div className="history-item-right">
                    <span className={`risk-level-pill pill-${tone}`}>
                      {entry.classification} · {entry.risk_score}
                    </span>
                    {onSelect && <ArrowRight size={14} className="history-arrow" />}
                  </div>
                </button>
                {onDelete && !compact && (
                  <button
                    type="button"
                    aria-label="Delete scan record"
                    className="btn btn-ghost-danger btn-sm"
                    style={{ padding: '0.28rem 0.42rem' }}
                    onClick={() => onDelete(entry.id)}
                    title="Delete this scan"
                  >
                    <X size={14} />
                  </button>
                )}
              </div>
            )
          })}
        </div>
      )}
    </section>
  )
}
