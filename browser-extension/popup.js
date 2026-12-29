const API_BASE = "http://127.0.0.1:8001"
const input = document.getElementById("input")
const status = document.getElementById("status")
const result = document.getElementById("result")
const textButton = document.getElementById("analyze-message")
const urlButton = document.getElementById("analyze-url")

function setLoading(loading) {
  textButton.disabled = loading
  urlButton.disabled = loading
  status.textContent = loading ? "Analyzing..." : "Connected"
}

function renderResult(data) {
  const score = Number(data.risk_score || 0)
  const tone = score >= 65 ? "danger" : score >= 35 ? "warning" : "safe"
  result.innerHTML = `
    <div class="verdict ${tone}">
      <strong>${escapeHtml(data.classification || "Unknown")} — Risk ${score}/100</strong>
      <p>${escapeHtml(data.primary_category || data.risk_level || "")}</p>
      <p>${escapeHtml((data.explanations || []).slice(0, 3).join(" "))}</p>
    </div>
  `
}

function escapeHtml(value) {
  const div = document.createElement("div")
  div.textContent = String(value)
  return div.innerHTML
}

async function request(path, body) {
  setLoading(true)
  result.innerHTML = ""

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    })

    const data = await response.json().catch(() => null)
    if (!response.ok) {
      throw new Error(data?.detail || data?.error || "The request failed.")
    }
    renderResult(data)
  } catch (error) {
    result.innerHTML = `<p class="error">${escapeHtml(error.message || "Could not reach ScamShield. Start the backend on port 8001.")}</p>`
  } finally {
    setLoading(false)
  }
}

textButton.addEventListener("click", () => {
  const text = input.value.trim()
  if (!text) {
    result.innerHTML = '<p class="error">Enter or select suspicious text first.</p>'
    return
  }
  request("/analyze", { message: text, source: "other" })
})

urlButton.addEventListener("click", () => {
  const url = input.value.trim()
  if (!url) {
    result.innerHTML = '<p class="error">Enter a URL first.</p>'
    return
  }
  request("/analyze-url", { url })
})

async function initialize() {
  try {
    const health = await fetch(`${API_BASE}/health`)
    if (!health.ok) throw new Error()
    status.textContent = "Backend connected"
  } catch {
    status.textContent = "Backend unavailable"
  }

  chrome.storage.local.get("pendingText", ({ pendingText }) => {
    if (pendingText) {
      input.value = pendingText
      chrome.storage.local.remove("pendingText")
    }
  })
}

initialize()
