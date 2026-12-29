function safeText(value, fallback = 'N/A') {
  if (value === null || value === undefined || value === '') return fallback
  return String(value)
}

export async function downloadAnalysisReport(result, originalInput, mode = 'message') {
  if (!result) return

  const { jsPDF } = await import('jspdf')

  const doc = new jsPDF({ unit: 'mm', format: 'a4' })
  const pageWidth = doc.internal.pageSize.getWidth()
  const pageHeight = doc.internal.pageSize.getHeight()
  const left = 16
  const right = 16
  const usableWidth = pageWidth - left - right
  let y = 16

  const ensureSpace = (height = 8) => {
    if (y + height > pageHeight - 16) {
      doc.addPage()
      y = 16
    }
  }

  const writeHeading = (text) => {
    ensureSpace(12)
    doc.setFont('helvetica', 'bold')
    doc.setFontSize(13)
    doc.setTextColor(40, 40, 55)
    doc.text(text, left, y)
    y += 8
  }

  const writeLines = (lines, size = 10) => {
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(size)
    doc.setTextColor(55, 55, 65)

    for (const line of lines) {
      const wrapped = doc.splitTextToSize(String(line), usableWidth)
      ensureSpace(wrapped.length * (size * 0.42 + 2))
      doc.text(wrapped, left, y)
      y += wrapped.length * (size * 0.42 + 2)
    }
  }

  doc.setFillColor(37, 30, 64)
  doc.rect(0, 0, pageWidth, 34, 'F')
  doc.setTextColor(255, 255, 255)
  doc.setFont('helvetica', 'bold')
  doc.setFontSize(20)
  doc.text('ScamShield AI', left, 15)
  doc.setFontSize(10)
  doc.setFont('helvetica', 'normal')
  doc.text('Threat Analysis Report', left, 23)
  doc.text(new Date().toLocaleString(), left, 29)
  y = 44

  writeHeading('Verdict')
  writeLines([
    `Classification: ${safeText(result.classification)}`,
    `Risk score: ${safeText(result.risk_score)} / 100`,
    `Risk level: ${safeText(result.risk_level)}`,
    `Primary category: ${safeText(result.primary_category, 'None detected')}`,
  ])

  const lang = typeof result.detected_language === 'object'
    ? result.detected_language?.label
    : result.detected_language
  writeLines([
    `Analysis mode: ${mode === 'url' ? 'Offline URL analysis' : 'Message analysis'}`,
    `Detected language: ${safeText(lang, 'Not specified')}`,
    `Model: ${safeText(result.model_name)}`,
  ])

  writeHeading('Warning Indicators')
  const warnings = result.warning_indicators || []
  if (warnings.length === 0) {
    writeLines(['No structured warning indicators were flagged.'])
  } else {
    writeLines(warnings.map((item, index) =>
      `${index + 1}. [${safeText(item.severity, 'low').toUpperCase()}] ${safeText(item.label)} - ${safeText(item.detail)}`
    ))
  }

  writeHeading('Analysis Explanations')
  const explanations = result.explanations || []
  if (explanations.length === 0) {
    writeLines(['No additional explanation was provided.'])
  } else {
    writeLines(explanations.map((item, index) => `${index + 1}. ${item}`))
  }

  writeHeading('Safety Recommendations')
  const isScam = ['Scam', 'High Risk', 'Suspicious'].includes(result.classification)
  const recommendations = isScam
    ? [
        'Do not click links, download attachments, or call numbers inside the message.',
        'Never share OTPs, UPI PINs, CVVs, passwords, or bank details.',
        'Verify independently through the official website or the number on your card.',
        'Block and report the sender through your carrier or official cybercrime channel.',
      ]
    : [
        'Stay cautious with unexpected links, attachments, or urgent requests.',
        'Verify unusual financial or login requests through a trusted channel.',
        'Never share one-time passcodes or UPI PINs.',
      ]
  writeLines(recommendations.map((item, index) => `${index + 1}. ${item}`))

  writeHeading('Input Privacy Note')
  writeLines([
    'This report intentionally omits the submitted message or URL text.',
    'The report contains only verdict metadata and safety guidance.',
  ])

  writeHeading('Disclaimer')
  writeLines([
    safeText(result.safety_disclaimer, 'A Safe verdict is not a guarantee. Verify unexpected requests independently.'),
  ])

  if (result.scan_id) {
    ensureSpace(8)
    doc.setFontSize(8)
    doc.setTextColor(120, 120, 130)
    doc.text(`Scan ID: ${result.scan_id}`, left, pageHeight - 9)
  }

  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
  doc.save(`ScamShield_Report_${stamp}.pdf`)
}
