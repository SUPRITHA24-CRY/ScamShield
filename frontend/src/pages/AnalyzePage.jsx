import React, { useRef, useState } from 'react'
import {
  ScanSearch,
  Link2,
  MessageSquare,
  AlertCircle,
  RotateCcw,
  Sparkles,
  Upload,
  QrCode,
  ShieldCheck,
} from 'lucide-react'
import { createWorker } from 'tesseract.js'
import { analyzeMessage, analyzeUrl } from '../api/client'
import { ScanningOverlay } from '../components/ScanningOverlay'
import { ResultsDashboard } from '../components/ResultsDashboard'
import { decodeQrFromFile, classifyQrPayload } from '../utils/qrScanner'

const EXAMPLE_MESSAGES = [
  {
    label: 'Digital Arrest Scam',
    source: 'whatsapp',
    text: 'Mumbai Cyber Cell Notice: A FedEx parcel with drugs was linked to your Aadhaar. You are under digital arrest. Stay on Skype video call immediately or an arrest warrant will be issued.',
  },
  {
    label: 'Fake APK (Wedding/Challan)',
    source: 'whatsapp',
    text: 'Please download and open Wedding_Invite.apk to see the card and location details.',
  },
  {
    label: 'Fake Electricity Helpline',
    source: 'sms',
    text: 'Dear customer, your electricity power will be disconnected tonight at 9:30 PM due to unpaid bill. Call our officer immediately at +91 9876543210.',
  },
  {
    label: 'Task / Review Scam',
    source: 'whatsapp',
    text: 'Part-time job! Like 3 YouTube videos and earn Rs 300 daily. Message our Telegram manager @task_bonus to unlock your prepaid task commission.',
  },
  {
    label: 'Call-Forwarding Hijack',
    source: 'sms',
    text: 'Courier delivery failed. Please dial *401*9876543210# to verify your number and share the 6-digit code sent to you by mistake.',
  },
  {
    label: 'Loan App / Blackmail',
    source: 'whatsapp',
    text: 'Your instant loan app payment is overdue! Pay Rs 8500 now or we will send your edited photos to all your contacts and family.',
  },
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

const EXAMPLE_QR_PAYLOADS = [
  {
    label: 'Fake UPI Refund QR',
    value:
      'upi://pay?pa=sbi-kyc-refund@ybl&pn=SBI%20Refund%20Desk&am=15000&cu=INR&tn=Scan%20and%20enter%20PIN%20to%20receive%20refund',
  },
  {
    label: 'Suspicious URL QR',
    value: 'http://hdfcbank-kyc-update.xyz/otp',
  },
]

const MAX_MESSAGE_LENGTH = 5000
const MAX_OCR_IMAGE_DIMENSION = 2600

async function prepareScreenshot(file) {
  let image
  let objectUrl

  try {
    if (typeof createImageBitmap === 'function') {
      image = await createImageBitmap(file)
    } else {
      objectUrl = URL.createObjectURL(file)
      image = new Image()
      image.src = objectUrl
      await image.decode()
    }

    if (image.width < 100 || image.height < 60) {
      throw new Error('The image is too small to read reliably.')
    }

    const scale = Math.min(
      1,
      MAX_OCR_IMAGE_DIMENSION / Math.max(image.width, image.height)
    )
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(image.width * scale))
    canvas.height = Math.max(1, Math.round(image.height * scale))

    const context = canvas.getContext('2d', { willReadFrequently: true })
    if (!context) throw new Error('Could not prepare the screenshot for OCR.')
    context.drawImage(image, 0, 0, canvas.width, canvas.height)

    const pixels = context.getImageData(0, 0, canvas.width, canvas.height)
    for (let index = 0; index < pixels.data.length; index += 4) {
      const gray =
        0.299 * pixels.data[index] +
        0.587 * pixels.data[index + 1] +
        0.114 * pixels.data[index + 2]
      const enhanced = Math.max(0, Math.min(255, (gray - 128) * 1.15 + 128))
      pixels.data[index] = enhanced
      pixels.data[index + 1] = enhanced
      pixels.data[index + 2] = enhanced
    }
    context.putImageData(pixels, 0, 0)
    return canvas
  } finally {
    if (image && typeof image.close === 'function') image.close()
    if (objectUrl) URL.revokeObjectURL(objectUrl)
  }
}

export function AnalyzePage({ onNewScan, restoredResult, sharedInput }) {
  const [mode, setMode] = useState(
    restoredResult?.type || sharedInput?.mode || 'message'
  )
  const [message, setMessage] = useState(
    sharedInput?.mode === 'message' ? sharedInput.input : ''
  )
  const [source, setSource] = useState(sharedInput?.source || 'sms')
  const [urlInput, setUrlInput] = useState(
    sharedInput?.mode === 'url' ? sharedInput.input : ''
  )
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(restoredResult || null)
  const [lastInput, setLastInput] = useState(restoredResult?.preview || '')
  const [resultMode, setResultMode] = useState(
    restoredResult?.type || sharedInput?.mode || 'message'
  )
  const [ocrLoading, setOcrLoading] = useState(false)
  const [ocrProgress, setOcrProgress] = useState(0)
  const [ocrStatus, setOcrStatus] = useState('')
  const [ocrFileName, setOcrFileName] = useState('')
  const [ocrConfidence, setOcrConfidence] = useState(null)
  const [qrLoading, setQrLoading] = useState(false)
  const [qrFileName, setQrFileName] = useState('')
  const [qrRawPayload, setQrRawPayload] = useState('')
  const imageInputRef = useRef(null)
  const qrInputRef = useRef(null)

  const inspectQrPayload = async (rawPayload) => {
    setError('')
    setQrRawPayload(rawPayload)
    const classified = classifyQrPayload(rawPayload)

    if (classified.payloadType === 'upi' || classified.payloadType === 'wifi') {
      setResult(classified)
      setResultMode('qr')
      setLastInput(rawPayload)
      onNewScan(rawPayload, classified, 'qr', 'qr')
      return
    }

    setLoading(true)
    setResult(null)
    try {
      if (classified.payloadType === 'url') {
        const data = await analyzeUrl(classified.value)
        setResult(data)
        setResultMode('url')
        setLastInput(classified.value)
        onNewScan(classified.value, data, 'url', 'qr')
      } else {
        const data = await analyzeMessage(classified.value, classified.source || 'other')
        setResult(data)
        setResultMode('message')
        setLastInput(classified.value)
        onNewScan(classified.value, data, 'message', 'qr')
      }
    } catch (err) {
      setError(err.message || 'Failed to analyze decoded QR content.')
    } finally {
      setLoading(false)
    }
  }

  const handleQrUpload = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return

    setError('')
    setResult(null)
    setQrRawPayload('')

    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      setError('Please upload a JPG, PNG, or WebP QR code image.')
      event.target.value = ''
      return
    }

    if (file.size > 10 * 1024 * 1024) {
      setError('QR image is too large. Please use an image under 10 MB.')
      event.target.value = ''
      return
    }

    setQrLoading(true)
    setQrFileName(file.name)
    try {
      const { raw } = await decodeQrFromFile(file)
      await inspectQrPayload(raw)
    } catch (qrError) {
      setError(
        qrError instanceof Error
          ? qrError.message
          : 'Could not decode a QR code from this image.'
      )
    } finally {
      setQrLoading(false)
      event.target.value = ''
    }
  }

  const handleScreenshot = async (event) => {
    const file = event.target.files?.[0]
    if (!file) return

    setError('')
    setOcrStatus('')
    setOcrProgress(0)
    setOcrConfidence(null)

    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.type)) {
      setError('Please upload a JPG, PNG, or WebP screenshot.')
      event.target.value = ''
      return
    }

    if (file.size > 10 * 1024 * 1024) {
      setError('Screenshot is too large. Please use an image under 10 MB.')
      event.target.value = ''
      return
    }

    setOcrLoading(true)
    setOcrFileName(file.name)
    let worker

    try {
      worker = await createWorker(['eng', 'hin', 'kan'], 1, {
        logger: (message) => {
          if (typeof message.progress === 'number') {
            setOcrProgress(Math.round(message.progress * 100))
          }
          if (message.status) {
            setOcrStatus(message.status.replace(/_/g, ' '))
          }
        },
      })

      const preparedScreenshot = await prepareScreenshot(file)
      const { data } = await worker.recognize(preparedScreenshot)
      const extractedText = (data.text || '')
        .replace(/[ \t]+\n/g, '\n')
        .replace(/\n{3,}/g, '\n\n')
        .trim()
        .slice(0, MAX_MESSAGE_LENGTH)

      if (!extractedText) {
        setError('No readable text was found. Try a sharper, well-lit screenshot.')
        return
      }

      setMessage(extractedText)
      setResult(null)
      const confidence = Math.round(data.confidence || 0)
      setOcrConfidence(confidence)
      setOcrStatus(
        confidence < 40
          ? `Extracted ${extractedText.length} characters with low OCR confidence (${confidence}%). Review and correct the text before analyzing.`
          : `Extracted ${extractedText.length} characters with ${confidence}% OCR confidence. Review before analyzing.`
      )
      setOcrProgress(100)
    } catch (ocrError) {
      console.error('Screenshot OCR failed:', ocrError)
      setError(
        ocrError instanceof Error &&
          ocrError.message === 'The image is too small to read reliably.'
          ? ocrError.message
          : 'Could not extract text from this screenshot. Try a sharper, well-lit image.'
      )
    } finally {
      if (worker) {
        try {
          await worker.terminate()
        } catch (terminateError) {
          console.warn('Could not cleanly stop OCR worker:', terminateError)
        }
      }
      setOcrLoading(false)
      event.target.value = ''
    }
  }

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
        setResultMode('message')
        setLastInput(trimmed)
        onNewScan(trimmed, data, 'message', source)
      } catch (err) {
        setError(err.message || 'Failed to analyze message.')
      } finally {
        setLoading(false)
      }
    } else if (mode === 'url') {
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
        setResultMode('url')
        setLastInput(trimmed)
        onNewScan(trimmed, data, 'url', 'url')
      } catch (err) {
        setError(err.message || 'Failed to analyze URL.')
      } finally {
        setLoading(false)
      }
    } else {
      const trimmed = qrRawPayload.trim()
      if (!trimmed) {
        setError('Please upload a QR code image or paste a QR payload to analyze.')
        return
      }
      await inspectQrPayload(trimmed)
    }
  }

  const handleClear = () => {
    setMessage('')
    setUrlInput('')
    setResult(null)
    setLastInput('')
    setError('')
    setOcrStatus('')
    setOcrProgress(0)
    setOcrFileName('')
    setOcrConfidence(null)
    setQrFileName('')
    setQrRawPayload('')
    if (imageInputRef.current) imageInputRef.current.value = ''
    if (qrInputRef.current) qrInputRef.current.value = ''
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
        <button
          type="button"
          role="tab"
          aria-selected={mode === 'qr'}
          className={`mode-tab ${mode === 'qr' ? 'active' : ''}`}
          onClick={() => {
            setMode('qr')
            setError('')
            setResult(null)
          }}
        >
          <QrCode size={16} />
          <span>QR Code Scanner</span>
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

            <div className="ocr-panel">
              <input
                ref={imageInputRef}
                id="screenshot-input"
                type="file"
                accept="image/jpeg,image/png,image/webp"
                className="ocr-file-input"
                onChange={handleScreenshot}
                disabled={ocrLoading || loading}
              />
              <label
                htmlFor="screenshot-input"
                className="ocr-upload"
              >
                <Upload size={16} />
                <span>{ocrLoading ? 'Extracting text…' : 'Upload scam screenshot'}</span>
              </label>

              {(ocrLoading || ocrStatus) && (
                <div className="ocr-progress-wrap" aria-live="polite">
                  {ocrFileName && <span className="ocr-file-name">{ocrFileName}</span>}
                  {ocrConfidence !== null && (
                    <span className={`ocr-confidence ${ocrConfidence < 40 ? 'low' : ''}`}>
                      OCR confidence: {ocrConfidence}%
                    </span>
                  )}
                  {ocrLoading && (
                    <div className="ocr-progress-track">
                      <div
                        className="ocr-progress-bar"
                        style={{ width: `${ocrProgress}%` }}
                      />
                    </div>
                  )}
                  {ocrStatus && <span className="ocr-status">{ocrStatus}</span>}
                </div>
              )}
            </div>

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
        ) : mode === 'url' ? (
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
        ) : (
          <>
            <label htmlFor="qr-payload-input" className="form-label">
              QR Code Image or Payload (decoded locally — never opened)
            </label>
            <div className="qr-dropzone">
              <input
                ref={qrInputRef}
                id="qr-file-input"
                type="file"
                accept="image/jpeg,image/png,image/webp"
                className="ocr-file-input"
                onChange={handleQrUpload}
                disabled={qrLoading || loading}
              />
              <label htmlFor="qr-file-input" className="qr-upload-btn">
                <QrCode size={22} />
                <div>
                  <strong>{qrLoading ? 'Decoding QR code…' : 'Upload QR Code Screenshot'}</strong>
                  <p>Supports JPG, PNG, or WebP. UPI links, URLs, SMS, and Wi-Fi QRs are inspected offline.</p>
                </div>
              </label>
              {qrFileName && (
                <span className="ocr-file-name qr-file-pill">
                  <ShieldCheck size={13} /> {qrFileName}
                </span>
              )}
            </div>

            <input
              id="qr-payload-input"
              type="text"
              className="url-text-input mono-text"
              maxLength={2048}
              placeholder="Decoded QR payload appears here (or paste a upi://pay?... link directly)"
              value={qrRawPayload}
              onChange={(e) => setQrRawPayload(e.target.value)}
            />

            <div className="examples-row">
              <span className="examples-label">
                <Sparkles size={13} /> Try example:
              </span>
              {EXAMPLE_QR_PAYLOADS.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  className="example-chip"
                  onClick={() => inspectQrPayload(ex.value)}
                >
                  {ex.label}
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
            {mode === 'message'
              ? `${message.length} / 5000 chars`
              : mode === 'url'
                ? `${urlInput.length} / 2048 chars`
                : `${qrRawPayload.length} / 2048 chars`}
          </div>
          <div className="action-buttons">
            <button
              type="button"
              className="btn btn-secondary"
              onClick={handleClear}
              disabled={loading || qrLoading}
            >
              <RotateCcw size={16} />
              <span>Clear</span>
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading || qrLoading}>
              <ScanSearch size={18} />
              <span>
                {loading || qrLoading
                  ? 'Scanning…'
                  : mode === 'message'
                    ? 'Analyze Message'
                    : mode === 'url'
                      ? 'Analyze URL'
                      : 'Analyze QR Payload'}
              </span>
            </button>
          </div>
        </div>
      </form>

      {(loading || qrLoading) && (
        <ScanningOverlay
          label={
            mode === 'message'
              ? 'Scanning message with ML classifier…'
              : mode === 'url'
                ? 'Running offline lexical URL inspection…'
                : 'Decoding QR code locally in your browser…'
          }
        />
      )}

      {!loading && !qrLoading && result && (
        <ResultsDashboard result={result} originalInput={lastInput} mode={resultMode} />
      )}
    </div>
  )
}
