const STORAGE_KEY = 'scamshield_recent_scans_v1'
const FEEDBACK_STORAGE_KEY = 'scamshield_pending_feedback_v1'
const MAX_HISTORY_ITEMS = 25

/**
 * Redact potential OTPs or long numeric sequences before storing a short preview
 * in browser localStorage for privacy.
 */
function makeSafePreview(text, maxLen = 110) {
  if (!text) return ''
  const redacted = text.replace(/\b\d{4,}\b/g, '[NUM]')
  return redacted.length > maxLen ? `${redacted.slice(0, maxLen)}…` : redacted
}

export function loadFeedbackHistory() {
  try {
    const raw = localStorage.getItem(FEEDBACK_STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function loadHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed : []
  } catch {
    return []
  }
}

export function saveScanToHistory(input, result, type = 'message', source = 'other') {
  const history = loadHistory()
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    type,
    source,
    preview: makeSafePreview(input),
    classification: result.classification,
    risk_score: result.risk_score,
    risk_level: result.risk_level,
    confidence_score: result.confidence_score ?? null,
    scam_probability: result.scam_probability ?? null,
    model_confidence: result.model_confidence ?? null,
    primary_category: result.primary_category ?? 'None detected',
    secondary_categories: result.secondary_categories ?? [],
    detected_language: result.detected_language ?? null,
    analysis_method: result.analysis_method ?? null,
    language_support_note: result.language_support_note ?? '',
    warning_indicators: result.warning_indicators ?? [],
    suspicious_keywords: result.suspicious_keywords ?? [],
    explanations: result.explanations ?? [],
    urls_detected: result.urls_detected ?? [],
    indicators: result.indicators ?? [],
    domain: result.domain ?? null,
    model_name: result.model_name ?? null,
    safety_disclaimer: result.safety_disclaimer ?? '',
    timestamp: new Date().toISOString(),
  }

  const next = [entry, ...history].slice(0, MAX_HISTORY_ITEMS)
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next))
  } catch {
    // Ignore storage quota errors gracefully
  }
  return next
}

export function saveFeedbackLocally(feedback) {
  try {
    const existing = loadFeedbackHistory()
    const next = [
      { ...feedback, created_at: new Date().toISOString() },
      ...existing,
    ].slice(0, 100)
    localStorage.setItem(FEEDBACK_STORAGE_KEY, JSON.stringify(next))
    return true
  } catch {
    return false
  }
}

export function clearHistory() {
  try {
    localStorage.removeItem(STORAGE_KEY)
  } catch {
    // Ignore
  }
  return []
}
