import React, { useEffect, useState } from 'react'
import { Navbar } from './components/Navbar'
import { HomePage } from './pages/HomePage'
import { AnalyzePage } from './pages/AnalyzePage'
import { AboutPage } from './pages/AboutPage'
import { AdminPage } from './pages/AdminPage'
import { HistoryPanel } from './components/HistoryPanel'
import {
  checkHealth,
  fetchHistory,
  deleteHistoryItem,
  clearRemoteHistory,
} from './api/client'
import { loadHistory, saveScanToHistory, clearHistory } from './utils/history'

export default function App() {
  const [activePage, setActivePage] = useState('home')
  const [backendStatus, setBackendStatus] = useState('checking')
  const [dbConnected, setDbConnected] = useState(false)
  const [history, setHistory] = useState(() => loadHistory())
  const [restoredResult, setRestoredResult] = useState(null)
  const [sharedInput, setSharedInput] = useState(null)

  useEffect(() => {
    if (!window.location.pathname.startsWith('/share-target')) return

    const params = new URLSearchParams(window.location.search)
    const title = (params.get('title') || '').trim()
    const text = (params.get('text') || '').trim()
    const url = (params.get('url') || '').trim()
    const combined = [title, text, url].filter(Boolean).join('\n').trim()

    if (combined) {
      const looksLikeUrl =
        /^https?:\/\//i.test(url || combined) &&
        (!text || text === url)
      setSharedInput({
        input: looksLikeUrl ? (url || combined) : combined,
        mode: looksLikeUrl ? 'url' : 'message',
        source: 'other',
      })
      setRestoredResult(null)
      setActivePage('analyze')
    }

    window.history.replaceState({}, '', '/')
  }, [])

  useEffect(() => {
    let mounted = true
    checkHealth()
      .then((res) => {
        if (!mounted) return
        setBackendStatus(res?.model_loaded ? 'online' : 'offline')
        const hasDb = Boolean(res?.database_connected)
        setDbConnected(hasDb)
        if (hasDb) {
          fetchHistory(25)
            .then((hRes) => {
              if (mounted && hRes?.db_available && Array.isArray(hRes.items)) {
                setHistory(
                  hRes.items.map((item) => ({
                    ...item,
                    timestamp: item.created_at,
                  }))
                )
              }
            })
            .catch(() => {})
        }
      })
      .catch(() => {
        if (mounted) {
          setBackendStatus('offline')
          setDbConnected(false)
        }
      })
    return () => {
      mounted = false
    }
  }, [])

  const handleNewScan = (input, result, type, source) => {
    if (result?.saved_to_db && result?.scan_id) {
      setDbConnected(true)
      const entry = {
        id: result.scan_id,
        type,
        source,
        preview: input.replace(/\b\d{4,}\b/g, '[NUM]').slice(0, 110),
        classification: result.classification,
        risk_score: result.risk_score,
        risk_level: result.risk_level,
        confidence_score: result.confidence_score ?? null,
        scam_probability: result.scam_probability ?? null,
        model_confidence: result.model_confidence ?? null,
        primary_category: result.primary_category ?? 'None detected',
        secondary_categories: result.secondary_categories ?? [],
        detected_language: result.detected_language ?? null,
        warning_indicators: result.warning_indicators ?? [],
        suspicious_keywords: result.suspicious_keywords ?? [],
        explanations: result.explanations ?? [],
        urls_detected: result.urls_detected ?? [],
        model_name: result.model_name ?? null,
        safety_disclaimer: result.safety_disclaimer ?? '',
        timestamp: new Date().toISOString(),
        saved_to_db: true,
      }
      setHistory((prev) => [entry, ...prev].slice(0, 25))
      saveScanToHistory(input, result, type, source)
    } else {
      const updated = saveScanToHistory(input, result, type, source)
      setHistory(updated)
    }
  }

  const handleDeleteItem = async (id) => {
    if (dbConnected) {
      try {
        await deleteHistoryItem(id)
      } catch {
        // Still remove locally so UI stays responsive
      }
    }
    setHistory((prev) => prev.filter((item) => item.id !== id))
  }

  const handleClearHistory = async () => {
    if (dbConnected) {
      try {
        await clearRemoteHistory()
      } catch {
        // Fall through to local clear
      }
    }
    setHistory(clearHistory())
  }

  const handleNavigate = (page) => {
    if (page !== 'analyze') {
      setRestoredResult(null)
    }
    setActivePage(page)
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleSelectHistory = (entry) => {
    setRestoredResult(entry)
    setActivePage('analyze')
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  return (
    <div className="app-shell">
      {/* Subtle ambient background glows */}
      <div className="ambient-glow glow-purple" aria-hidden="true" />
      <div className="ambient-glow glow-blue" aria-hidden="true" />
      <div className="ambient-glow glow-red" aria-hidden="true" />
      <div className="cosmic-grid" aria-hidden="true" />

      <Navbar
        activePage={activePage}
        onNavigate={handleNavigate}
        backendStatus={backendStatus}
        historyCount={history.length}
      />

      <main className="main-content container">
        {activePage === 'home' && (
          <HomePage
            onNavigate={handleNavigate}
            history={history}
            onSelectHistory={handleSelectHistory}
          />
        )}

        {activePage === 'analyze' && (
          <AnalyzePage
            key={restoredResult?.id || sharedInput?.input || 'fresh'}
            onNewScan={handleNewScan}
            restoredResult={restoredResult}
            sharedInput={sharedInput}
          />
        )}

        {activePage === 'history' && (
          <div className="page animate-fade-in">
            <div className="page-heading">
              <h1>Scan History</h1>
              <p>
                Review your recent message and URL scans. Entries are stored locally in your
                browser with long numeric sequences automatically redacted.
              </p>
            </div>
            <HistoryPanel
              items={history}
              onClear={handleClearHistory}
              onDelete={handleDeleteItem}
              onSelect={handleSelectHistory}
              dbConnected={dbConnected}
            />
          </div>
        )}

        {activePage === 'admin' && <AdminPage history={history} />}

        {activePage === 'about' && <AboutPage />}
      </main>

      <footer className="footer">
        <div className="container footer-inner">
          <span>
            <strong>ScamShield AI</strong> — Intelligent Scam Message Detector
          </span>
          <span className="muted-note">
            Probabilistic ML analysis • Verify unexpected links and OTP requests independently
          </span>
        </div>
      </footer>
    </div>
  )
}
