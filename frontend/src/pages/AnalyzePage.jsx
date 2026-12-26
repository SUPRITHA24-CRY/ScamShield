import React, { useState } from 'react'
import {
  ScanSearch,
  Link2,
  MessageSquare,
  AlertCircle,
  RotateCcw,
  Sparkles,
} from 'lucide-react'
import { analyzeMessage, analyzeUrl } from '../api/client'
import { ScanningOverlay } from '../components/ScanningOverlay'
import { ResultsDashboard } from '../components/ResultsDashboard'

const EXAMPLE_MESSAGES = [
  {
    label: 'UPI / Banking Fraud',
    source: 'sms',
    text: 'URGENT! Your SBI bank account KYC is expired. Scan this QR code and enter your UPI PIN to receive your refund: http://paypa1.com/verify',
  },
  {
    label: 'OTP Theft (Hindi)',
    source: 'sms',
    text: 'चेतावनी: आपका बैंक खाता बंद हो जाएगा। तुरंत अपना ओटीपी भेजें और केवाईसी अपडेट करें।',
  },
  {
    label: 'Lottery Scam (Kannada)',
    source: 'whatsapp',
    text: 'ಅಭಿನಂದನೆಗಳು! ನೀವು ಲಾಟರಿ ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಾ. ತಕ್ಷಣವೇ ನಿಮ್ಮ ಒಟಿಪಿ ಕಳುಹಿಸಿ.',
  },
  {
    label: 'Investment Scam',
    source: 'whatsapp',
    text: 'Join our VIP crypto trading group! Guaranteed returns, double your money in 7 days with 100% profit.',
  },
  {
    label: 'Delivery Scam',
    source: 'sms',
    text: 'India Post: Your parcel delivery failed due to incomplete address. Update details within 24 hours: http://bit.ly/parcel-fix',
  },
  {
    label: 'Normal Chat',
    source: 'whatsapp',
    text: 'Hey, are we still meeting for lunch at 1pm tomorrow near the library?',
  },
]

const EXAMPLE_URLS = [
  'http://paypa1.com/login-verify',
  'http://hdfcbank-kyc-update.xyz/otp',
  'https://bit.ly/free-prize-claim',
  'https://github.com/features',
]

const MAX_MESSAGE_LENGTH = 5000

export function AnalyzePage({ onNewScan, restoredResult }) {
  const [mode, setMode] = useState(restoredResult?.type || 'message')
  const [message, setMessage] = useState('')
  const [source, setSource] = useState('sms')
  const [urlInput, setUrlInput] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(restoredResult || null)
  const [lastInput, setLastInput] = useState(restoredResult?.preview || '')

  const handleMessagePaste = (event) => {
    const clipboardData = event.clipboardData
    if (!clipboardData) return

    const pastedText =
      clipboardData.getData('text/plain') || clipboardData.getData('text')
    if (!pastedText) return

    event.preventDefault()

    const input = event.currentTarget
    const start = input.selectionStart
    const end = input.selectionEnd
    const availableLength = Math.max(
      0,
      MAX_MESSAGE_LENGTH - (input.value.length - (end - start))
    )
    const insertedText = pastedText.slice(0, availableLength)
    const nextMessage =
      input.value.slice(0, start) + insertedText + input.value.slice(end)
    const cursorPosition = start + insertedText.length

    setMessage(nextMessage)
    requestAnimationFrame(() => {
      if (input.isConnected) input.setSelectionRange(cursorPosition, cursorPosition)
    })
  }

  const handleAnalyze = async (e) => {
    e.preventDefault()
    setError('')

    if (mode === 'message') {
      const trimmed = message.trim()
      if (!trimmed) {
        setError('Please enter a message to analyze.')
        return
      }
      setLoading(true)
      setResult(null)
      try {
        const data = await analyzeMessage(trimmed, source)
        setResult(data)
        setLastInput(trimmed)
        onNewScan(trimmed, data, 'message', source)
      } catch (err) {
        setError(err.message || 'Failed to analyze message.')
      } finally {
        setLoading(false)
      }
    } else {
      const trimmed = urlInput.trim()
      if (!trimmed) {
        setError('Please enter a URL to analyze.')
        return
      }
      setLoading(true)
      setResult(null)
      try {
        const data = await analyzeUrl(trimmed)
        setResult(data)
        setLastInput(trimmed)
        onNewScan(trimmed, data, 'url', 'url')
      } catch (err) {
        setError(err.message || 'Failed to analyze URL.')
      } finally {
        setLoading(false)
      }
    }
  }

  const handleClear = () => {
    setMessage('')
    setUrlInput('')
    setResult(null)
    setLastInput('')
    setError('')
  }

  return (
    <div className="page animate-fade-in">
      <div className="page-heading">
        <h1>Threat Analyzer</h1>
        <p>
          Paste any suspicious message or URL below. Every analysis is performed live by the
          FastAPI backend and trained Scikit-learn model.
        </p>
      </div>

      {/* Mode toggle */}
      <div className="mode-tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'message'}
          className={`mode-tab ${mode === 'message' ? 'active' : ''}`}
          onClick={() => {
            setMode('message')
            setError('')
            setResult(null)
          }}
        >
          <MessageSquare size={16} />
          <span>Message Analyzer</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'url'}
          className={`mode-tab ${mode === 'url' ? 'active' : ''}`}
          onClick={() => {
            setMode('url')
            setError('')
            setResult(null)
          }}
        >
          <Link2 size={16} />
          <span>URL Analyzer (Offline)</span>
        </button>
      </div>

      {/* Input Form */}
      <form className="card scanner-form" onSubmit={handleAnalyze}>
        {mode === 'message' ? (
          <>
            <div className="form-top-row">
              <label htmlFor="message-input" className="form-label">
                Message Content
              </label>
              <div className="source-select-wrap">
                <label htmlFor="source-select" className="muted-label">
                  Channel:
                </label>
                <select
                  id="source-select"
                  className="source-select"
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                >
                  <option value="sms">SMS</option>
                  <option value="whatsapp">WhatsApp</option>
                  <option value="email">Email</option>
                  <option value="other">Other</option>
                </select>
              </div>
            </div>

            <textarea
              id="message-input"
              className="message-textarea"
              rows={6}
              maxLength={MAX_MESSAGE_LENGTH}
              placeholder="Paste the SMS, WhatsApp message, OTP alert, prize notification, or job offer here…"
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              onPaste={handleMessagePaste}
            />

            <div className="examples-row">
              <span className="examples-label">
                <Sparkles size={13} /> Try example:
              </span>
              {EXAMPLE_MESSAGES.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  className="example-chip"
                  onClick={() => {
                    setMessage(ex.text)
                    setSource(ex.source)
                    setError('')
                  }}
                >
                  {ex.label}
                </button>
              ))}
            </div>
          </>
        ) : (
          <>
            <label htmlFor="url-input" className="form-label">
              Suspicious URL (never visited or opened)
            </label>
            <input
              id="url-input"
              type="text"
              className="url-text-input mono-text"
              maxLength={2048}
              placeholder="e.g. http://paypal.login-verify-account.xyz/update"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
            />
            <div className="examples-row">
              <span className="examples-label">
                <Sparkles size={13} /> Try example:
              </span>
              {EXAMPLE_URLS.map((u) => (
                <button
                  key={u}
                  type="button"
                  className="example-chip mono-chip"
                  onClick={() => {
                    setUrlInput(u)
                    setError('')
                  }}
                >
                  {u.length > 34 ? `${u.slice(0, 34)}…` : u}
                </button>
              ))}
            </div>
          </>
        )}

        {error && (
          <div className="error-banner" role="alert">
            <AlertCircle size={18} />
            <span>{error}</span>
          </div>
        )}

        <div className="form-actions">
          <div className="char-counter">
            {mode === 'message' ? `${message.length} / 5000 chars` : `${urlInput.length} / 2048 chars`}
          </div>
          <div className="action-buttons">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleClear}
              disabled={loading}
            >
              <RotateCcw size={16} />
              <span>Clear</span>
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              <ScanSearch size={18} />
              <span>{loading ? 'Scanning…' : mode === 'message' ? 'Analyze Message' : 'Analyze URL'}</span>
            </button>
          </div>
        </div>
      </form>

      {loading && (
        <ScanningOverlay
          label={
            mode === 'message'
              ? 'Scanning message with ML classifier…'
              : 'Running offline lexical URL inspection…'
          }
        />
      )}

      {!loading && result && (
        <ResultsDashboard result={result} originalInput={lastInput} mode={mode} />
      )}
    </div>
  )
}
