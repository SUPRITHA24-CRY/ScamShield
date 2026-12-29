const rawApiBase = import.meta.env.VITE_API_BASE_URL || ''
const API_BASE_URL = (
  import.meta.env.PROD &&
  (!rawApiBase || rawApiBase.includes('127.0.0.1') || rawApiBase.includes('localhost'))
    ? ''
    : rawApiBase || 'http://127.0.0.1:8001'
).replace(/\/+$/, '')

async function request(path, options = {}) {
  const controller = new AbortController()
  const timeoutId = setTimeout(() => controller.abort(), 15000)

  const token = localStorage.getItem('scamshield_auth_token')
  const authHeaders = token ? { Authorization: `Bearer ${token}` } : {}

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      headers: {
        'Content-Type': 'application/json',
        ...authHeaders,
        ...options.headers,
      },
      signal: controller.signal,
      ...options,
    })

    const data = await response.json().catch(() => null)

    if (!response.ok) {
      const detail =
        data?.detail ||
        data?.details?.map((d) => `${d.field}: ${d.message}`).join('; ') ||
        data?.error ||
        `Request failed with status ${response.status}`
      throw new Error(detail)
    }

    return data
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error('Request timed out. Verify that the FastAPI backend is running.')
    }
    if (err instanceof TypeError && err.message.includes('fetch')) {
      throw new Error(
        `Cannot reach ScamShield backend at ${API_BASE_URL}. Start FastAPI on port 8000 and try again.`
      )
    }
    throw err
  } finally {
    clearTimeout(timeoutId)
  }
}

export function checkHealth() {
  return request('/health', { method: 'GET' })
}

export function analyzeMessage(message, source = 'other') {
  return request('/analyze', {
    method: 'POST',
    body: JSON.stringify({ message, source }),
  })
}

export function analyzeUrl(url) {
  return request('/analyze-url', {
    method: 'POST',
    body: JSON.stringify({ url }),
  })
}

export function fetchHistory(limit = 25) {
  return request(`/history?limit=${limit}`, { method: 'GET' })
}

export function deleteHistoryItem(scanId) {
  return request(`/history/${encodeURIComponent(scanId)}`, { method: 'DELETE' })
}

export function clearRemoteHistory() {
  return request('/history', { method: 'DELETE' })
}

export function fetchStats() {
  return request('/stats', { method: 'GET' })
}

export function submitFeedback(feedback) {
  return request('/feedback', {
    method: 'POST',
    body: JSON.stringify(feedback),
  })
}

export function fetchFeedbackStats() {
  return request('/feedback/stats', { method: 'GET' })
}

export { API_BASE_URL }
