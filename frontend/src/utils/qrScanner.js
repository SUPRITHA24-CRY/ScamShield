import jsQR from 'jsqr'

const MAX_QR_DIMENSION = 1600

const SUSPICIOUS_UPI_TERMS = [
  { term: 'refund', label: 'Refund lure in payment request', severity: 'high', points: 32, detail: 'You never need to scan a QR code or enter your UPI PIN to receive a refund.' },
  { term: 'cashback', label: 'Cashback lure in QR', severity: 'high', points: 30, detail: 'QR codes requesting payment disguised as cashback are a classic UPI fraud tactic.' },
  { term: 'receive', label: 'Fake "receive money" phrasing', severity: 'high', points: 32, detail: 'Scanning a UPI QR code sends money out of your account — it never credits funds to you.' },
  { term: 'kyc', label: 'KYC urgency term', severity: 'high', points: 28, detail: 'Banks do not collect KYC updates through third-party UPI payment QR codes.' },
  { term: 'otp', label: 'OTP reference in UPI note', severity: 'high', points: 28, detail: 'UPI transaction notes referencing OTP verification are strongly linked to scams.' },
  { term: 'pin', label: 'UPI PIN mention in note', severity: 'high', points: 26, detail: 'Payment notes referencing your PIN attempt to trick you into authorizing a debit.' },
  { term: 'prize', label: 'Prize/reward lure', severity: 'high', points: 28, detail: 'Winning a prize or reward never requires authorizing a UPI payment.' },
  { term: 'lottery', label: 'Lottery lure', severity: 'high', points: 30, detail: 'Lottery claim QR codes are designed to drain your bank account.' },
  { term: 'reward', label: 'Reward claim lure', severity: 'medium', points: 20, detail: 'Verify any reward claim directly inside the official app rather than via QR.' },
  { term: 'verify', label: 'Verification lure', severity: 'medium', points: 18, detail: 'Account verification should happen only inside your bank’s official app.' },
  { term: 'urgent', label: 'Urgency pressure language', severity: 'medium', points: 15, detail: 'Scammers add urgency to stop you from inspecting the payee details.' },
  { term: 'fine', label: 'Fine / penalty lure', severity: 'medium', points: 20, detail: 'Verify traffic challans or penalties only on official government portals.' },
  { term: 'challan', label: 'Challan payment lure', severity: 'high', points: 25, detail: 'Fake e-challan QR codes are frequently circulated over WhatsApp and SMS.' },
  { term: 'police', label: 'Law-enforcement impersonation', severity: 'high', points: 32, detail: 'Official agencies do not demand fines or bail via WhatsApp/SMS UPI QR codes.' },
  { term: 'arrest', label: 'Threat / intimidation language', severity: 'high', points: 35, detail: 'Claims of arrest or legal action tied to a QR payment indicate a scam.' },
  { term: 'customs', label: 'Parcel/customs fee lure', severity: 'high', points: 26, detail: 'Delivery or customs fees should only be paid on the courier’s verified portal.' },
  { term: 'claim', label: 'Claim lure in QR', severity: 'medium', points: 18, detail: 'Be cautious with QR codes instructing you to "claim" money or benefits.' },
]

const IMPERSONATION_VPA_KEYWORDS = [
  'sbi',
  'hdfc',
  'icici',
  'axis',
  'kotak',
  'rbi',
  'kyc',
  'refund',
  'support',
  'helpline',
  'customercare',
  'customer-care',
  'cashback',
  'reward',
  'lottery',
  'gov',
  'cyber',
  'police',
  'indiapost',
  'parcel',
]

const SAFE_UPI_HANDLE_RE = /^[a-z0-9._-]+@[a-z0-9.-]+$/i

async function loadImageToCanvas(file, maxDimension = MAX_QR_DIMENSION) {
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

    const scale = Math.min(1, maxDimension / Math.max(image.width, image.height))
    const canvas = document.createElement('canvas')
    canvas.width = Math.max(1, Math.round(image.width * scale))
    canvas.height = Math.max(1, Math.round(image.height * scale))

    const ctx = canvas.getContext('2d', { willReadFrequently: true })
    if (!ctx) throw new Error('Could not initialize image canvas for QR decoding.')

    // Fill white background for transparent PNG QR codes
    ctx.fillStyle = '#ffffff'
    ctx.fillRect(0, 0, canvas.width, canvas.height)
    ctx.drawImage(image, 0, 0, canvas.width, canvas.height)

    return { canvas, ctx, width: canvas.width, height: canvas.height }
  } finally {
    if (image && typeof image.close === 'function') image.close()
    if (objectUrl) URL.revokeObjectURL(objectUrl)
  }
}

export async function decodeQrFromFile(file) {
  const { ctx, width, height } = await loadImageToCanvas(file)
  const imageData = ctx.getImageData(0, 0, width, height)

  // First pass: original image
  let decoded = jsQR(imageData.data, width, height, {
    inversionAttempts: 'attemptBoth',
  })

  if (!decoded) {
    // Second pass: boosted grayscale contrast for blurry or low-light photos
    const copy = new Uint8ClampedArray(imageData.data)
    for (let i = 0; i < copy.length; i += 4) {
      const gray = 0.299 * copy[i] + 0.587 * copy[i + 1] + 0.114 * copy[i + 2]
      const boosted = gray < 140 ? 0 : 255
      copy[i] = boosted
      copy[i + 1] = boosted
      copy[i + 2] = boosted
    }
    decoded = jsQR(copy, width, height, {
      inversionAttempts: 'attemptBoth',
    })
  }

  if (!decoded || !decoded.data) {
    throw new Error('No QR code found in this image. Try a clearer, cropped screenshot of the QR code.')
  }

  return {
    raw: decoded.data.trim(),
    width,
    height,
  }
}

export function analyzeUpiUri(rawUri) {
  let parsed
  try {
    parsed = new URL(rawUri)
  } catch {
    return null
  }

  const scheme = parsed.protocol.replace(':', '').toLowerCase()
  const action = (parsed.hostname || parsed.pathname || '').replace(/^\/+/, '').toLowerCase()
  const params = parsed.searchParams

  const pa = (params.get('pa') || '').trim()
  const pn = (params.get('pn') || '').trim()
  const am = (params.get('am') || '').trim()
  const cu = (params.get('cu') || 'INR').trim().toUpperCase()
  const tn = (params.get('tn') || '').trim()
  const tr = (params.get('tr') || '').trim()
  const mc = (params.get('mc') || '').trim()
  const mode = (params.get('mode') || '').trim()

  const warningIndicators = []
  const explanations = []
  const suspiciousKeywords = []
  let score = 0

  if (action === 'collect') {
    score += 35
    warningIndicators.push({
      code: 'upi_collect_request',
      label: 'UPI Collect (Debit) Request',
      severity: 'high',
      detail: 'This QR triggers a collect request that pulls money OUT of your account.',
      risk_points: 35,
    })
    explanations.push('This is a UPI collect request. Approving it will deduct money from your bank account.')
  } else {
    explanations.push('UPI QR codes authorize outgoing payments — they are never required to receive money or refunds.')
  }

  if (!pa || !SAFE_UPI_HANDLE_RE.test(pa)) {
    score += 20
    warningIndicators.push({
      code: 'invalid_vpa',
      label: 'Malformed or Missing UPI ID',
      severity: 'medium',
      detail: 'The payee UPI address (pa) is missing or does not follow a standard handle@psp format.',
      risk_points: 20,
    })
    explanations.push('Payee UPI ID is missing or unusually formatted.')
  }

  const combinedText = `${pa} ${pn} ${tn}`.toLowerCase()
  const matchedTerms = new Set()
  for (const rule of SUSPICIOUS_UPI_TERMS) {
    if (combinedText.includes(rule.term) && !matchedTerms.has(rule.term)) {
      matchedTerms.add(rule.term)
      suspiciousKeywords.push(rule.term)
      score += rule.points
      warningIndicators.push({
        code: `upi_term_${rule.term}`,
        label: rule.label,
        severity: rule.severity,
        detail: rule.detail,
        risk_points: rule.points,
      })
      explanations.push(rule.detail)
    }
  }

  const vpaLocal = pa.split('@')[0]?.toLowerCase() || ''
  const impersonated = IMPERSONATION_VPA_KEYWORDS.find((kw) => vpaLocal.includes(kw))
  if (impersonated && !mc) {
    score += 25
    warningIndicators.push({
      code: 'upi_brand_impersonation',
      label: 'Possible Official/Bank Impersonation',
      severity: 'high',
      detail: `UPI ID "${pa}" contains "${impersonated}" without a verified merchant code (mc).`,
      risk_points: 25,
    })
    explanations.push(`The UPI ID uses "${impersonated}" without a merchant category code — common in impersonation scams.`)
  }

  const numericAmount = parseFloat(am)
  if (am && !Number.isNaN(numericAmount)) {
    if (numericAmount >= 10000) {
      score += 22
      warningIndicators.push({
        code: 'upi_high_amount',
        label: 'High Pre-filled Payment Amount',
        severity: 'high',
        detail: `This QR pre-fills a payment of ${cu} ${numericAmount.toLocaleString('en-IN')}. Verify carefully before entering your PIN.`,
        risk_points: 22,
      })
      explanations.push(`Pre-filled amount is ${cu} ${numericAmount.toLocaleString('en-IN')} — entering your UPI PIN will immediately send this amount.`)
    } else if (numericAmount > 0) {
      score += 8
      warningIndicators.push({
        code: 'upi_preset_amount',
        label: 'Pre-filled Amount Embedded',
        severity: 'low',
        detail: `Scanning this QR pre-fills ${cu} ${numericAmount.toLocaleString('en-IN')} to debit from your account.`,
        risk_points: 8,
      })
      explanations.push(`Pre-filled debit amount detected: ${cu} ${numericAmount.toLocaleString('en-IN')}.`)
    }
  }

  if (!mc) {
    score += 6
    explanations.push('No merchant category code (mc) is present; this looks like a personal or unverified UPI handle.')
  }

  const riskScore = Math.min(100, Math.round(score))
  const classification =
    riskScore >= 60 ? 'High Risk' : riskScore >= 25 ? 'Suspicious' : 'Likely Legitimate'
  const riskLevel =
    riskScore >= 60 ? 'High' : riskScore >= 25 ? 'Medium' : 'Low'

  return {
    payloadType: 'upi',
    classification,
    risk_score: riskScore,
    risk_level: riskLevel,
    confidence_score: Math.min(95, 55 + warningIndicators.length * 8),
    scam_probability: null,
    primary_category: riskScore >= 25 ? 'UPI fraud' : 'None detected',
    secondary_categories: [],
    model_name: 'Offline QR / UPI Inspector',
    language_support_note: 'Parsed locally in your browser — no payment app was opened.',
    suspicious_keywords: suspiciousKeywords,
    warning_indicators: warningIndicators,
    explanations,
    urls_detected: [],
    upi_details: {
      scheme,
      action: action || 'pay',
      pa: pa || 'Not specified',
      pn: pn || 'Not specified',
      am: am ? `${cu} ${am}` : 'User-entered',
      tn: tn || 'None',
      tr: tr || 'None',
      mc: mc || 'None (unverified/personal)',
      mode: mode || 'Standard',
    },
    safety_disclaimer:
      'Never enter your UPI PIN to receive money, cashback, or a refund. Always confirm the payee name and amount before paying.',
  }
}

export function classifyQrPayload(raw) {
  const trimmed = (raw || '').trim()
  const lower = trimmed.toLowerCase()

  if (lower.startsWith('upi://')) {
    const upiResult = analyzeUpiUri(trimmed)
    if (upiResult) return upiResult
  }

  if (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('www.')
  ) {
    return {
      payloadType: 'url',
      value: trimmed,
    }
  }

  if (lower.startsWith('smsto:') || lower.startsWith('sms:')) {
    const body = trimmed.replace(/^smsto?:/i, '').split(':').slice(1).join(':').trim()
    return {
      payloadType: 'message',
      value: body || trimmed,
      source: 'sms',
    }
  }

  if (lower.startsWith('wifi:')) {
    const ssidMatch = trimmed.match(/S:([^;]*)/i)
    const authMatch = trimmed.match(/T:([^;]*)/i)
    return {
      payloadType: 'wifi',
      classification: authMatch?.[1]?.toLowerCase() === 'nopass' ? 'Suspicious' : 'Safe',
      risk_score: authMatch?.[1]?.toLowerCase() === 'nopass' ? 35 : 5,
      risk_level: authMatch?.[1]?.toLowerCase() === 'nopass' ? 'Medium' : 'Low',
      confidence_score: 80,
      scam_probability: null,
      primary_category: 'None detected',
      secondary_categories: [],
      model_name: 'Offline QR Inspector',
      language_support_note: 'Parsed locally in your browser — did not connect to Wi-Fi.',
      suspicious_keywords: authMatch?.[1]?.toLowerCase() === 'nopass' ? ['open network'] : [],
      warning_indicators:
        authMatch?.[1]?.toLowerCase() === 'nopass'
          ? [
              {
                code: 'open_wifi_qr',
                label: 'Open (Unencrypted) Wi-Fi Network',
                severity: 'medium',
                detail: 'This QR joins an open Wi-Fi network without a password. Traffic can be intercepted.',
                risk_points: 35,
              },
            ]
          : [],
      explanations: [
        `Wi-Fi Network Name (SSID): ${ssidMatch?.[1] || 'Unknown'}`,
        `Encryption: ${authMatch?.[1] || 'Unknown'}`,
        'Avoid banking or entering passwords on unknown public Wi-Fi networks.',
      ],
      urls_detected: [],
      safety_disclaimer: 'This QR code contains Wi-Fi credentials. Only join networks you trust.',
    }
  }

  return {
    payloadType: 'message',
    value: trimmed,
    source: 'other',
  }
}
